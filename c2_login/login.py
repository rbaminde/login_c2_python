"""Login FVE do C2 Santander: requests para o grosso + Chromium headless so no
login (obrigatorio pela Akamai Bot Manager).

Os POST no host de login (authenticate/fator/OTP) passam por um Chromium real via
patchright (sob xvfb, sem janela): request puro leva 403 "Access Denied" da Akamai
mesmo com JA3 de Chrome. O resto (handshake FVE, authorize, JSON) e requests puro,
e Node.js executa a criptografia oficial (DLECC) localmente. Depois do token, nao
precisa mais de browser.
Dependencias: requests, curl_cffi, beautifulsoup4, python-dotenv, patchright (+
Chromium), pyvirtualdisplay (+ xvfb), Node.js e get_fve_token (OTP por e-mail).

O access_token FVE NAO substitui o par x-uid/jwt do C2. Este modulo so valida o
login FVE e entrega a sessao autenticada; o bootstrap do produto C2 (ticket +
handshake PNG, token rotativo png-oauth) e uma etapa separada, fora deste projeto.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from queue import Queue, Empty
from tempfile import TemporaryDirectory
from threading import Thread
from time import sleep, time
from urllib.parse import urljoin, urlsplit, parse_qs, urlencode

import requests
from requests.structures import CaseInsensitiveDict
from bs4 import BeautifulSoup
from dotenv import load_dotenv

try:
   from curl_cffi import requests as _curl_requests
   _ERROS_REDE = (requests.RequestException, _curl_requests.RequestsError)
except Exception:
   _curl_requests = None
   _ERROS_REDE = (requests.RequestException,)


PORTAL = 'https://www.parceirosantander.com.br'
ESB = 'https://esbapi.santander.com.br'
CROSS = 'https://cross.api.santander.com.br'
LOGIN = 'https://login.santander.com.br'
UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36')
TRUSTED_HOSTS = {urlsplit(u).hostname for u in (PORTAL, ESB, CROSS, LOGIN)}


from ._errors import LoginError   # compartilhada entre as variantes


class _RespBrowser:
   """Resposta de uma requisicao feita por fetch DENTRO da pagina (pilha de rede
   do Chromium: mesmo JA3 e _abck que o sensor validou). Adapta a interface usada
   no _request (status_code/url/headers/text/content/json)."""

   _browser = True

   def __init__(self, status_code, url, headers, text):
      self.status_code = status_code
      self.url = url
      self.headers = headers
      self._text = text or ''

   @property
   def text(self):
      return self._text

   @property
   def content(self):
      return self._text.encode('utf-8', 'ignore')

   def json(self):
      return json.loads(self._text)


_JS_FETCH = '''async (a) => {
   const opt = {method: a.method, credentials: 'include', redirect: 'manual'};
   const headers = {};
   if (a.contentType) headers['Content-Type'] = a.contentType;
   if (a.accept) headers['Accept'] = a.accept;
   opt.headers = headers;
   if (a.body !== null) opt.body = a.body;
   let status = 0, text = '', url = a.url;
   try {
      const r = await fetch(a.url, opt);
      status = r.status; url = r.url || a.url;
      try { text = await r.text(); } catch (e) { text = ''; }
   } catch (e) {}
   return {status: status, text: text, url: url};
}'''


_JS_SUBMIT = '''(a) => {
   const f = document.createElement('form');
   f.method = a.method; f.action = a.url; f.acceptCharset = 'UTF-8';
   for (const kv of a.fields) {
      const i = document.createElement('input');
      i.type = 'hidden'; i.name = kv[0]; i.value = kv[1];
      f.appendChild(i);
   }
   document.body.appendChild(f);
   f.submit();
}'''


def eh_bloqueio_akamai(err):
   t = str(err).lower()
   return any(s in t for s in ('http 403', 'access denied', 'forbidden', 'waf'))


NODE_RUNNER = r'''
const fs = require('fs'), vm = require('vm'), crypto = require('crypto');
const readline = require('readline');
function reply(o) { process.stdout.write(JSON.stringify(o) + '\n'); }
class Storage {
  constructor() { this.values = new Map(); }
  getItem(k) { return this.values.get(k) ?? null; }
  setItem(k,v) { this.values.set(k,String(v)); }
  removeItem(k) { this.values.delete(k); }
}
const ctx = {
  crypto: { getRandomValues: a => {
    crypto.randomFillSync(new Uint8Array(a.buffer, a.byteOffset, a.byteLength));
    return a;
  } },
  navigator: {appName:'Netscape', userAgent:'node.js'},
  location: {href:'https://www.parceirosantander.com.br/spa-base/landing-page'},
  Storage, sessionStorage:new Storage(), setTimeout, clearTimeout,
  console: {log(){}, warn(){}, error(){}},
};
ctx.window=ctx; ctx.self=ctx; ctx.globalThis=ctx;
vm.createContext(ctx);
let engine;
try {
  const config=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
  if(config.mode==='portal') {
    const modules={}, cache={};
    ctx.webpackChunkfve_spa_base={push:chunk=>Object.assign(modules,chunk[1])};
    vm.runInContext(fs.readFileSync(config.files[0],'utf8'),ctx,{timeout:10000});
    function load(id) {
      if(cache[id]) return cache[id].exports;
      if(!modules[id]) throw Error('Dependencia do bundle ausente');
      const m=cache[id]={exports:{}};
      modules[id](m,m.exports,load); return m.exports;
    }
    load.d=(o,defs)=>{for(const k in defs) if(!Object.hasOwn(o,k))
      Object.defineProperty(o,k,{enumerable:true,get:defs[k]});};
    load.n=m=>{const g=m&&m.__esModule?()=>m.default:()=>m;load.d(g,{a:g});return g;};
    load.r=o=>Object.defineProperty(o,'__esModule',{value:true});
    load.o=(o,k)=>Object.prototype.hasOwnProperty.call(o,k);
    load.g=ctx; load.nmd=m=>(m.paths=[],m.children=[],m);
    const id=Object.keys(modules).find(k=>{
      const s=String(modules[k]);
      return s.includes('DLDH.client-private-key') && s.includes('createDiffieHellman');
    });
    if(!id) throw Error('Modulo DLDH nao encontrado no bundle atual');
    const d=load(id);
    engine={init:()=>d.Ts(ctx.sessionStorage),encApp:d.AI,encMF:d.Qv,decApp:d.bT,
      encMany:(a,k)=>a.map(v=>d.AI(String(v),k)),
      decMany:(a,k)=>a.map(b=>{try{return d.bT(b,k);}catch(e){return null;}})};
  } else {
    if(config.mode==='c2') {
      ctx.System={
        registry:{get:()=>({prepareGlobal:()=>()=>({})})},
        registerDynamic:(name,deps,executing,fn)=>fn.call({},()=>({}),{}, {id:name}),
      };
    }
    for(const file of config.files)
      vm.runInContext(fs.readFileSync(file,'utf8'),ctx,{filename:file,timeout:10000});
    const d=ctx.DLECC;
    engine={init:()=>d.init(),encApp:(v,k)=>d.encryptToApp(v,k),
      encMF:(v,k)=>d.encryptToMF(v,k),decApp:(v,k)=>d.decryptFromApp(v,k),
      encMany:(a,k)=>a.map(v=>d.encryptToApp(String(v),k)),
      decMany:(a,k)=>a.map(b=>{try{return d.decryptFromApp(b,k);}catch(e){return null;}})};
  }
  for(const name of ['init','encApp','encMF','decApp','encMany','decMany'])
    if(typeof engine[name]!=='function') throw Error('Interface de criptografia mudou');
  reply({ready:true});
} catch(e) { reply({error:'Inicializacao da criptografia: '+e.message}); process.exit(1); }
readline.createInterface({input:process.stdin}).on('line',line=>{
  try {
    const cmd=JSON.parse(line);
    if(!Object.hasOwn(engine,cmd.cmd)) throw Error('Comando desconhecido');
    reply({ok:engine[cmd.cmd](cmd.v,cmd.key)});
  } catch(e) { reply({error:'Falha na operacao de criptografia ('+e.name+')'}); }
});
'''


class DLECCNode:
   """Mantem o par de chaves vivo; cada chamada tem timeout e propaga erros."""
   def __init__(self, mode, files, directory, timeout=20):
      node = shutil.which('node')
      if not node:
         raise LoginError('Node.js nao encontrado no PATH.')
      self.timeout = timeout
      runner = directory / 'runner.cjs'
      runner.write_text(NODE_RUNNER, encoding='utf-8')
      config = directory / (mode + '.json')
      config.write_text(json.dumps({'mode': mode, 'files': [str(p) for p in files]}), encoding='utf-8')
      self.p = subprocess.Popen([node, str(runner), str(config)], stdin=subprocess.PIPE,
         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding='utf-8',
         bufsize=1, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
      self._queue = Queue()
      self._reader = Thread(target=self._read, daemon=True)
      self._reader.start()
      try:
         if not self._reply().get('ready'):
            raise LoginError('Node nao confirmou a inicializacao da criptografia.')
      except BaseException:
         self.close()
         raise

   def _read(self):
      try:
         for line in self.p.stdout:
            self._queue.put(line)
      finally:
         self._queue.put(None)

   def _reply(self):
      try:
         line = self._queue.get(timeout=self.timeout)
      except Empty:
         self.close()
         raise LoginError('Timeout na criptografia Node.') from None
      if not line:
         raise LoginError('O processo de criptografia encerrou inesperadamente.')
      try:
         result = json.loads(line)
      except ValueError:
         raise LoginError('Resposta invalida do processo de criptografia.') from None
      if result.get('error'):
         raise LoginError(result['error'])
      return result

   def _call(self, cmd, v=None, key=None):
      try:
         self.p.stdin.write(json.dumps({'cmd': cmd, 'v': v, 'key': key}) + '\n')
         self.p.stdin.flush()
      except (OSError, ValueError):
         raise LoginError('Nao foi possivel comunicar com a criptografia Node.') from None
      value = self._reply().get('ok')
      if not isinstance(value, str) or not value:
         raise LoginError('A criptografia retornou um resultado vazio.')
      return value

   def _call_lote(self, cmd, valores, key, esperado):
      """Variante em LOTE: uma unica ida ao Node para N itens, em vez de N idas.
      O resultado e uma lista do mesmo tamanho (itens que falharam vem None)."""
      try:
         self.p.stdin.write(json.dumps({'cmd': cmd, 'v': valores, 'key': key}) + '\n')
         self.p.stdin.flush()
      except (OSError, ValueError):
         raise LoginError('Nao foi possivel comunicar com a criptografia Node.') from None
      value = self._reply().get('ok')
      if not isinstance(value, list) or len(value) != esperado:
         raise LoginError('A criptografia retornou um lote invalido.')
      return value

   def alive(self):
      return self.p.poll() is None

   def init(self):
      return self._call('init')

   def enc_app(self, v, key):
      return self._call('encApp', str(v), key)

   def enc_mf(self, v, key):
      return self._call('encMF', str(v), key)

   def dec_app(self, v, key):
      return self._call('decApp', v, key)

   def enc_many(self, valores, key):
      valores = [str(v) for v in valores]
      if not valores:
         return []
      return self._call_lote('encMany', valores, key, len(valores))

   def dec_many(self, blobs, key):
      blobs = list(blobs)
      if not blobs:
         return []
      return self._call_lote('decMany', blobs, key, len(blobs))

   def close(self):
      if self.p.poll() is None:
         self.p.terminate()
         try:
            self.p.wait(timeout=3)
         except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait(timeout=3)
      self._reader.join(timeout=1)
      try:
         self.p.stdin.close()
         self.p.stdout.close()
      except Exception:
         pass


class LoginFVERequests:
   def __init__(self, num_robo=None, user=None, password=None, email=None,
                env_file=None, otp_provider=None, impersonate=None):
      load_dotenv(env_file or Path(__file__).with_name('.env'))
      if num_robo is not None and not user:
         raise LoginError('Passe user, password e email diretamente (ou via C2_USER/'
                          'C2_PASSWORD/C2_EMAIL no .env); num_robo nao e suportado neste projeto.')
      self.user = re.sub(r'\D', '', str(user or os.getenv('C2_USER') or ''))
      self.password = password or os.getenv('C2_PASSWORD')
      self.email_user = email or os.getenv('C2_EMAIL')
      self.otp_provider = otp_provider or self.get_token
      self._impersonate = impersonate
      if impersonate and _curl_requests is not None:
         self.session = _curl_requests.Session(impersonate=impersonate)
         self._timeout = 40
         self.session.headers.update({'Accept-Language': 'pt-BR,pt;q=0.9'})
      else:
         self.session = requests.Session()
         self._timeout = (10, 40)
         self.session.headers.update({'User-Agent': UA, 'Accept-Language': 'pt-BR,pt;q=0.9'})
      self.crypto = self.login_crypto = None
      self.key = self.ticket = self.access_token = self.refresh_token = None
      self.hash_validator = None
      self.perfil = None
      self.config = None
      self._tmp = TemporaryDirectory(prefix='c2_login_')
      self._dir = Path(self._tmp.name)
      self._pw = self._pw_browser = self._pw_ctx = self._pw_page = self._pw_disp = None
      _proxy = (os.getenv('HTTPS_PROXY') or os.getenv('https_proxy')
                or os.getenv('HTTP_PROXY') or os.getenv('http_proxy') or '').strip()
      self._proxies = {'http': _proxy, 'https': _proxy} if _proxy else None

   @staticmethod
   def _trusted(url):
      u = urlsplit(url)
      if u.scheme != 'https' or u.hostname not in TRUSTED_HOSTS or u.username or u.password or u.port not in (None, 443):
         raise LoginError('O portal retornou um destino de autenticacao inesperado.')

   def _request(self, method, url, **kwargs):
      """Cookies por dominio; redirects controlados para nao reenviar segredos."""
      for _ in range(12):
         self._trusted(url)
         if self._usar_browser(url):
            r = self._fetch_browser(method, url, kwargs)
         else:
            if self._proxies:
               kwargs.setdefault('proxies', self._proxies)
            try:
               r = self.session.request(method, url, allow_redirects=False, timeout=self._timeout, **kwargs)
            except _ERROS_REDE as exc:
               raise LoginError('Falha de rede ao acessar o portal (' + type(exc).__name__ + ').') from None
         if r.status_code >= 400:
            code = ' (ASF_IE_0003)' if 'ASF_IE_0003' in r.text else ''
            if os.getenv('C2_DIAG'):
               print(f'  [diag] {r.status_code} {urlsplit(url).path} browser={getattr(r, "_browser", False)} '
                     f'body[:2500]={r.text[:2500]!r}')
            raise LoginError(f'{method} {urlsplit(url).path}: HTTP {r.status_code}{code}.')
         if r.status_code not in (301, 302, 303, 307, 308):
            return r
         if not r.headers.get('Location'):
            raise LoginError('Redirecionamento sem Location.')
         target = urljoin(r.url, r.headers['Location'])
         self._trusted(target)
         if self.config and urlsplit(target)._replace(query='', fragment='').geturl() == self.config['redirect_uri']:
            r.url = target
            return r
         if method.upper() != 'GET' and r.status_code in (307, 308):
            raise LoginError('Redirecionamento inesperado preservando o POST de autenticacao.')
         method, url = 'GET', target
         kwargs = {'headers': {'Referer': urlsplit(r.url)._replace(query='', fragment='').geturl()}}
      raise LoginError('Limite de redirecionamentos atingido.')

   def _usar_browser(self, url):
      """Chamadas ao host de login (Akamai) passam pelo browser aquecido: mesmo
      JA3/_abck que o sensor validou. O curl_cffi so quebraria o _abck (403)."""
      return self._pw_ctx is not None and urlsplit(url).hostname == urlsplit(LOGIN).hostname

   def _fetch_browser(self, method, url, kwargs):
      """POST de formulario (authenticate/fator/OTP) -> navegacao real do Chromium
      (Sec-Fetch-Mode: navigate); o Akamai barra esses POST quando vem como fetch.
      Handshake JSON e GET seguem por fetch in-page."""
      if method.upper() == 'POST' and kwargs.get('data') is not None:
         return self._nav_form(method, url, kwargs['data'])
      return self._fetch_inpage(method, url, kwargs)

   def _fetch_inpage(self, method, url, kwargs):
      """fetch DENTRO da pagina (JA3 real) para JSON/GET; le status/headers reais
      pela camada de rede do Playwright. redirect:'manual' para o _request tratar."""
      headers = kwargs.get('headers') or {}
      body = None
      content_type = None
      if kwargs.get('json') is not None:
         body = json.dumps(kwargs['json'], separators=(',', ':'))
         content_type = 'application/json'
      elif kwargs.get('data') is not None:
         body = urlencode(list(kwargs['data']))
         content_type = 'application/x-www-form-urlencoded'
      if kwargs.get('params'):
         sep = '&' if '?' in url else '?'
         url = url + sep + urlencode({k: str(v) for k, v in kwargs['params'].items()})
      arg = {'url': url, 'method': method, 'body': body,
             'contentType': content_type, 'accept': headers.get('Accept')}
      alvo = url.split('?')[0]
      try:
         with self._pw_page.expect_response(
               lambda rp: rp.url.split('?')[0] == alvo and rp.request.method == method,
               timeout=60000) as info:
            res = self._pw_page.evaluate(_JS_FETCH, arg)
         net = info.value
      except Exception as exc:
         raise LoginError('Falha de rede no browser Akamai (' + type(exc).__name__ + ').') from None
      text = res.get('text', '') if isinstance(res, dict) else ''
      return _RespBrowser(net.status, net.url or url, CaseInsensitiveDict(dict(net.headers)), text)

   def _nav_form(self, method, url, data):
      """Submete um form oculto na pagina: o Chromium navega de verdade (JA3 real +
      Sec-Fetch navigate). Para 200 devolve o HTML da proxima tela; o redirect do OTP
      pro redirect_uri e' capturado por route (pega o ?code antes do SPA limpar)."""
      fields = [[k, '' if v is None else str(v)] for k, v in data]
      capturado = {}
      redirect_uri = self.config.get('redirect_uri') if self.config else None
      padrao = (redirect_uri + '*') if redirect_uri else None

      def _rota(route):
         try:
            capturado['url'] = route.request.url
            route.abort()
         except Exception:
            try:
               route.continue_()
            except Exception:
               pass

      alvo = url.split('?')[0]
      net = None
      if padrao:
         self._pw_page.route(padrao, _rota)
      try:
         try:
            with self._pw_page.expect_response(
                  lambda rp: rp.request.is_navigation_request() and rp.url.split('?')[0] == alvo,
                  timeout=60000) as info:
               self._pw_page.evaluate(_JS_SUBMIT, {'method': method, 'url': url, 'fields': fields})
            net = info.value
         except Exception:
            net = None
         if not capturado:
            for _estado in ('domcontentloaded', 'networkidle'):
               try:
                  self._pw_page.wait_for_load_state(_estado, timeout=20000)
               except Exception:
                  pass
            try:
               self._pw_page.wait_for_selector('form', timeout=20000)
            except Exception:
               pass
      finally:
         if padrao:
            try:
               self._pw_page.unroute(padrao, _rota)
            except Exception:
               pass
      if capturado.get('url'):
         return _RespBrowser(302, url, CaseInsensitiveDict({'Location': capturado['url']}), '')
      if net is None:
         raise LoginError('Falha de navegacao no browser Akamai (sem resposta).')
      html = ''
      try:
         html = self._pw_page.content()
      except Exception:
         html = ''
      return _RespBrowser(net.status, self._pw_page.url, CaseInsensitiveDict(dict(net.headers)), html)

   def _fechar_pw(self):
      for obj, meth in ((self._pw_page, 'close'), (self._pw_ctx, 'close'),
                        (self._pw_browser, 'close'), (self._pw, 'stop'),
                        (self._pw_disp, 'stop')):
         try:
            if obj is not None:
               getattr(obj, meth)()
         except Exception:
            pass
      self._pw = self._pw_browser = self._pw_ctx = self._pw_page = self._pw_disp = None

   @staticmethod
   def _json(r):
      try:
         data = r.json()
      except ValueError:
         raise LoginError('O portal retornou HTML onde era esperado JSON.') from None
      if not isinstance(data, dict):
         raise LoginError('Formato JSON inesperado.')
      return data

   def _download(self, url, filename):
      r = self._request('GET', url)
      try:
         source = r.content.decode('utf-8-sig')
      except UnicodeDecodeError:
         raise LoginError('O JavaScript recebido nao esta em UTF-8.') from None
      if '<html' in source[:500].lower() or '<!doctype' in source[:500].lower():
         raise LoginError('O download do JavaScript retornou uma pagina HTML.')
      path = self._dir / filename
      path.write_text(source, encoding='utf-8')
      return path

   def preparar(self):
      """Handshake FVE + authorize com ticket; nao envia usuario/senha."""
      if self.crypto:
         raise LoginError('Use uma nova instancia para iniciar outra sessao.')
      r = self._request('GET', PORTAL + '/spa-base/landing-page')
      soup = BeautifulSoup(r.text, 'html.parser')
      script = next((s['src'] for s in soup.select('script[src]')
                     if re.search(r'(?:^|/)main\.[^/]+\.js$', s['src'])), None)
      if not script:
         raise LoginError('Bundle principal do portal nao encontrado.')
      base = urljoin(r.url, soup.select_one('base[href]')['href']) if soup.select_one('base[href]') else r.url
      bundle = self._download(urljoin(base, script), 'portal.js')
      source = bundle.read_text(encoding='utf-8')

      def setting(pattern):
         match = re.search(pattern, source)
         if not match:
            raise LoginError('A configuracao publica do portal mudou; revisar o bundle.')
         return match.group(1)
      self.config = {
         'client_id': setting(r'oauth2:\{rhsso:\{[^}]*clientId:"([^"]+)"'),
         'client_secret': os.getenv('C2_CLIENT_SECRET') or setting(r'oauth2:\{rhsso:\{[^}]*clientSecret:"([^"]+)"'),
         'redirect_uri': setting(r'oauth2:\{rhsso:\{[^}]*redirectUri:"([^"]+)"'),
         'gw': setting(r'appKeys:\{spa:\{zup:"([^"]+)"'),
      }
      self._trusted(self.config['redirect_uri'])
      self.crypto = DLECCNode('portal', [bundle], self._dir)
      public_key = self.crypto.init()
      kx = self._json(self._request('POST', ESB + '/cryptographic-security/v2/key/public',
         params={'gw-app-key': self.config['gw']},
         json={'clientPublicKey': public_key, 'system': 'FVE'},
         headers={'Origin': PORTAL, 'Referer': PORTAL + '/', 'Accept': 'application/json'}))
      self.key, self.ticket = kx.get('serverPublicKey'), kx.get('ticket')
      if not self.key or not self.ticket:
         raise LoginError('Handshake FVE nao retornou chave e ticket.')
      print('[1/5] Handshake FVE concluido.')
      r = self._request('GET', CROSS + '/auth/oauth/v1/authorize', params={
         'response_type': 'code', 'scope': 'openid cpf', 'client_id': self.config['client_id'],
         'auth_type': 'cpf', 'redirect_uri': self.config['redirect_uri'],
         'system': 'FVE', 'ticket': self.ticket})
      soup = BeautifulSoup(r.text, 'html.parser')
      if not soup.select_one('form#kc-form-login') or not soup.select_one('#form'):
         raise LoginError('Formulario de credenciais nao encontrado apos authorize.')
      files = []
      for tag in soup.select('script[src]'):
         url = urljoin(r.url, tag['src'])
         if '/js/DLECC/' in urlsplit(url).path:
            files.append(self._download(url, 'login_' + Path(urlsplit(url).path).name))
      if not files:
         raise LoginError('Bibliotecas DLECC nao encontradas no formulario atual.')
      self.login_crypto = DLECCNode('login', files, self._dir)
      print('[2/5] Formulario e criptografia das credenciais prontos.')
      return r

   def _submit(self, response, form, values):
      if form is None or form.get('method', '').lower() != 'post':
         raise LoginError('Formulario POST esperado nao encontrado.')
      action = urljoin(response.url, form.get('action') or response.url)
      data = [(e['name'], e.get('value', '')) for e in form.select('input[name]')
              if e.get('type', '').lower() == 'hidden' and not e.has_attr('disabled')
              and e['name'] not in values]
      data.extend(values.items())
      return self._request('POST', action, data=data, headers={
         'Origin': LOGIN, 'Referer': response.url,
         'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'})

   @staticmethod
   def get_token(email):
      from get_fve_token import fetch_token_simple
      if not all(os.getenv(k) for k in ('GRAPH_TENANT_ID', 'GRAPH_CLIENT_ID', 'GRAPH_CLIENT_SECRET')):
         raise LoginError('Configure GRAPH_TENANT_ID/CLIENT_ID/CLIENT_SECRET ou use OTP manual.')
      return fetch_token_simple(mailbox=email,
         subject_keyword='Santander, sua segurança em primeiro lugar',
         timeout_seconds=300, mark_read=True)

   def _aquecer_abck(self, url):
      try:
         from patchright.sync_api import sync_playwright
         print('[akamai] usando patchright')
      except Exception:
         try:
            from playwright.sync_api import sync_playwright
         except Exception:
            print('[akamai] playwright indisponivel; sem aquecimento do _abck')
            return
      try:
         from pyvirtualdisplay import Display
         self._pw_disp = Display(visible=0, size=(1400, 900))
         self._pw_disp.start()
      except Exception:
         self._pw_disp = None
      cookies = []
      ua = None
      try:
         self._pw = sync_playwright().start()
         # headless REAL e' detectado pela Akamai (devolve stub ~344 bytes sem form).
         # Linux: headful sob xvfb (display virtual) = invisivel. Windows: nao tem
         # xvfb, entao sobe headful mas com a janela FORA da tela (window-position
         # negativo) = passa a Akamai e nenhuma janela visivel aparece.
         _headless = False if os.name == 'nt' else (self._pw_disp is None)
         _args = ['--no-sandbox', '--disable-dev-shm-usage',
                  '--disable-blink-features=AutomationControlled']
         if os.name == 'nt':
            _args += ['--window-position=-32000,-32000', '--window-size=1400,900']
         else:
            _args.append('--start-maximized')
         launch_kwargs = dict(headless=_headless, args=_args)
         proxy = (os.getenv('HTTPS_PROXY') or os.getenv('https_proxy')
                  or os.getenv('HTTP_PROXY') or os.getenv('http_proxy') or '').strip()
         if proxy:
            u = urlsplit(proxy)
            pr = {'server': f'{u.scheme}://{u.hostname}' + (f':{u.port}' if u.port else '')}
            if u.username:
               pr['username'] = u.username
            if u.password:
               pr['password'] = u.password
            launch_kwargs['proxy'] = pr
            print(f'[akamai] proxy ativo no browser de aquecimento: {pr["server"]}')
         self._pw_browser = self._pw.chromium.launch(**launch_kwargs)
         self._pw_ctx = self._pw_browser.new_context(no_viewport=True)
         self._pw_page = self._pw_ctx.new_page()
         self._pw_page.goto(url, wait_until='load', timeout=60000)
         try:
            ua = self._pw_page.evaluate('() => navigator.userAgent')
         except Exception:
            ua = None

         def _abck_ok():
            v = next((c['value'] for c in self._pw_ctx.cookies() if c['name'] == '_abck'), '')
            return '~0~' in v

         def _mexer():
            try:
               for x, y in ((220, 260), (640, 420), (420, 620), (300, 500), (700, 300)):
                  self._pw_page.mouse.move(x, y, steps=10)
                  self._pw_page.mouse.wheel(0, 300)
                  sleep(0.5)
            except Exception:
               pass

         fim = time() + 60
         while time() < fim and not _abck_ok():
            _mexer()
         if not _abck_ok():
            try:
               self._pw_page.reload(wait_until='load', timeout=60000)
            except Exception:
               pass
            fim = time() + 45
            while time() < fim and not _abck_ok():
               _mexer()
         cookies = self._pw_ctx.cookies()
      except Exception as exc:
         print(f'[akamai] aquecimento do _abck falhou ({type(exc).__name__})')
         self._fechar_pw()
         return
      n = 0
      for c in cookies:
         dom = (c.get('domain') or '').lstrip('.')
         if 'santander' not in dom:
            continue
         try:
            self.session.cookies.set(c['name'], c['value'], domain=dom, path=c.get('path') or '/')
            n += 1
         except Exception:
            pass
      if ua:
         self.session.headers['User-Agent'] = ua
      validado = any(c['name'] == '_abck' and '~0~' in c['value'] for c in cookies)
      print(f'[akamai] _abck {"validado" if validado else "coletando"}; {n} cookies injetados; UA_alinhado={bool(ua)}')

   def _pagina_como_resposta(self):
      """Envolve a pagina atual do browser como uma resposta para o fluxo seguir a
      partir da sessao Keycloak do browser (a mesma que vai submeter o form)."""
      try:
         return _RespBrowser(200, self._pw_page.url, CaseInsensitiveDict({}), self._pw_page.content())
      except Exception:
         return None

   def login(self):
      if not all((self.user, self.password, self.email_user)):
         raise LoginError('Configure C2_USER, C2_PASSWORD e C2_EMAIL ou passe as credenciais.')
      r = self.preparar()
      if self._impersonate:
         self._aquecer_abck(r.url)
         if self._pw_ctx is not None:
            pagina = self._pagina_como_resposta()
            if pagina is not None:
               r = pagina
      soup = BeautifulSoup(r.text, 'html.parser')
      button = soup.select_one('#kc-form-login-btn')
      match = re.search(r'preEncrypt\(\s*[`\'\"]true[`\'\"]\s*,\s*[`\'\"]([^`\'\"]+)',
                        button.get('onclick', '') if button else '')
      if not match:
         raise LoginError('Configuracao de cifra do formulario nao reconhecida.')
      kx = self._json(self._request('POST', match.group(1),
         json={'clientPublicKey': self.login_crypto.init(), 'system': 'OA2'},
         headers={'Origin': LOGIN, 'Referer': LOGIN + '/', 'Accept': 'application/json'}))
      if not kx.get('serverPublicKey') or not kx.get('ticket'):
         raise LoginError('Handshake de credenciais incompleto.')
      payload = {'username': self.login_crypto.enc_app(self.user, kx['serverPublicKey']),
                 'secret': self.login_crypto.enc_mf(self.password, kx['serverPublicKey'])}
      r = self._submit(r, soup.select_one('form#kc-form-login'), {
         'hiddenTicket': kx['ticket'], 'hiddenPayload': json.dumps(payload, separators=(',', ':'))})
      soup = BeautifulSoup(r.text, 'html.parser')
      form = soup.select_one('form#kc-form-second-factor')
      radio = form.select_one('input#email[name="factorOption"]') if form else None
      if radio is None or radio.has_attr('disabled') or not radio.get('value'):
         if os.getenv('C2_DIAG'):
            print(f'  [diag] pos-login form2fa={bool(form)} radio={radio} url={r.url} body[:3500]={r.text[:3500]!r}')
         raise LoginError('Credenciais nao avancaram para a selecao do fator e-mail.')
      r = self._submit(r, form, {'factorOption': radio['value']})
      soup = BeautifulSoup(r.text, 'html.parser')
      field = soup.select_one('input#token[name]')
      if field is None:
         raise LoginError('Formulario de OTP nao encontrado apos selecionar e-mail.')
      print('[3/5] Codigo enviado por e-mail; aguardando OTP.')
      token = str(self.otp_provider(self.email_user) or '').strip()
      if not re.fullmatch(r'[0-9]{6}', token):
         raise LoginError('OTP ausente ou invalido; esperado codigo de seis digitos.')
      r = self._submit(r, field.find_parent('form'), {
         field['name']: token, 'hiddenTicket': '', 'expiredToken': '',
         'hiddenPayload': json.dumps({'token': token}, separators=(',', ':'))})
      callback = urlsplit(r.url)
      if callback._replace(query='', fragment='').geturl() != self.config['redirect_uri']:
         raise LoginError('OTP nao concluiu o login; callback OAuth nao recebido.')
      query = parse_qs(callback.query)
      if query.get('error') or not query.get('code'):
         raise LoginError('Callback OAuth sem codigo de autorizacao.')
      token_data = self._json(self._request('POST', CROSS + '/auth/oauth/v1/token',
         params={'gw-app-key': self.config['client_id']},
         data={'grant_type': 'authorization_code', 'code': query['code'][0],
               'client_id': self.config['client_id'], 'client_secret': self.config['client_secret'],
               'redirect_uri': self.config['redirect_uri']},
         headers={'Origin': PORTAL, 'Referer': PORTAL + '/'}))
      self.access_token = token_data.get('access_token')
      self.refresh_token = token_data.get('refresh_token')
      if not self.access_token:
         raise LoginError('OAuth nao retornou access_token.')
      print('[4/5] Token OAuth recebido; validando acesso autenticado.')
      self.perfil = self._call('GET', '/exp_management_access_forca_vendas_externas/v2/logins')
      content = self.perfil.get('_content') if isinstance(self.perfil, dict) else None
      if (not isinstance(content, list) or not content or not isinstance(content[0], dict)
            or not content[0].get('userInfo')):
         raise LoginError('OAuth recebido, mas o perfil FVE nao confirmou uma sessao utilizavel.')
      print('[5/5] Login FVE validado por requests (perfil autenticado decifrado).')
      self._fechar_pw()
      return self.session

   def _call(self, method, path, body=None):
      """API FVE: OAuth e envelope DLDH. Nao e o Bearer rotativo do C2."""
      if not self.access_token:
         raise LoginError('Realize o login antes de acessar a API FVE.')
      if not path.startswith('/') or path.startswith('//'):
         raise LoginError('Informe um caminho relativo da API FVE.')
      headers = {'Authorization': 'Bearer ' + self.access_token,
                 'Referer': PORTAL + '/', 'Origin': PORTAL,
                 'Accept': 'application/json, text/plain, */*', 'Content-Type': 'application/json'}
      if self.hash_validator:
         headers['hash-validator'] = self.hash_validator
      kwargs = {'headers': headers, 'params': {'gw-app-key': self.config['client_id']}}
      if body is not None:
         kwargs['json'] = {'request': self.crypto.enc_app(json.dumps(body, separators=(',', ':')), self.key)}
      r = self._request(method, CROSS + path, **kwargs)
      self.hash_validator = r.headers.get('hash-validator', self.hash_validator)
      data = self._json(r)
      if isinstance(data.get('response'), str):
         try:
            return json.loads(self.crypto.dec_app(data['response'], self.key))
         except ValueError:
            raise LoginError('Resposta FVE nao pode ser decifrada como JSON.') from None
      return data

   def renovar_token(self):
      """Renova o OAuth FVE preservando o contexto criptografico da sessao."""
      if not self.refresh_token or not self.config:
         raise LoginError('Sessao FVE sem refresh_token; realize novo login.')
      data = self._json(self._request('POST', CROSS + '/auth/oauth/v1/token',
         params={'gw-app-key': self.config['client_id']},
         data={'grant_type': 'refresh_token', 'refresh_token': self.refresh_token,
               'client_id': self.config['client_id'], 'client_secret': self.config['client_secret']},
         headers={'Origin': PORTAL, 'Referer': PORTAL + '/'}))
      if not data.get('access_token'):
         raise LoginError('Renovacao FVE nao retornou access_token.')
      self.access_token = data['access_token']
      self.refresh_token = data.get('refresh_token') or self.refresh_token

   def close(self):
      self._fechar_pw()
      for engine in (self.login_crypto, self.crypto):
         if engine:
            engine.close()
      self.login_crypto = self.crypto = None
      try:
         self.session.close()
      except Exception:
         pass
      try:
         self._tmp.cleanup()
      except Exception:
         pass
      self.key = self.ticket = self.access_token = self.refresh_token = None
      self.hash_validator = self.perfil = None

   def __enter__(self):
      return self

   def __exit__(self, *exc):
      self.close()
