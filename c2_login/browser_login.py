"""Login C2 com BROWSER vivo + bootstrap DLECC.

Use esta variante quando o robo precisa CIFRAR/DECIFRAR payloads com o DLECC
(a cripto do C2 que roda dentro do navegador). O browser fica ABERTO depois do
login, porque `enc()`/`dec()` executam o `window.DLECC` na pagina.

Fluxo:
  - abre um Chromium (patchright, anti-deteccao Akamai), loga no FVE + 2FA
  - abre o C2 (card PNG) e captura a KEY do DLECC, o token rotativo e os cookies
  - devolve um objeto com `.session` (requests autenticada) + `.enc()/.dec()`

Extraido do c2_hibrido.py (robo de pagamentos). Mantem a mesma logica de login
que ja passa pelo Akamai. NAO inclui a coleta/parse/banco do robo original.

Requer: patchright (>=1.64, Python 3.9+), Node.js nao e' necessario aqui (a
cripto roda no proprio browser via window.DLECC), get_fve_token para o OTP.
"""
import os
import base64
from time import sleep, time

import requests

from playwright.sync_api import TimeoutError as PWTimeout
# patchright: fork do playwright que corrige o vazamento Runtime.enable usado
# pelo Akamai Bot Manager. Sem ele o POST de auth e' barrado (403/timeout no 2FA).
try:
   from patchright.sync_api import sync_playwright
except Exception:
   from playwright.sync_api import sync_playwright

from ._errors import LoginError   # mesma excecao das duas variantes


GW = "bfa4d8e04f460137b98e005056a171c8"        # gw-app-key do gateway Zup (esbapi)
ESB = "https://esbapi.santander.com.br"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
TELEMETRY_PATTERNS = (
   "**/humans-channels-applications-monitoring/**",
   "**/exp_recording_log_forca_vendas_externas/**",
   "**/*monitoring*",
   "**/tickets_internal_channels/**",
)


class C2Browser:
   """Sessao C2 com browser vivo. Nao instancie direto a menos que precise de
   controle fino: prefira `c2_login.login_browser(...)` que ja chama `.login()`.

   Depois de `.login(bootstrap_doc)`:
     .session        -> requests.Session autenticada (cookies do C2)
     .key            -> KEY de sessao do DLECC
     .jwt / .xuid    -> token rotativo atual (renova sozinho a cada .call())
     .company_code   -> codigo da empresa do usuario FVE (se descoberto)
     .enc(v)/.dec(b) -> cifra/decifra um valor pelo DLECC (roda no browser)
     .call(...)      -> request autenticado no esbapi com token rotativo
   O browser PRECISA continuar aberto enquanto voce usar enc/dec. Chame .close()
   no fim (ou use como context manager: `with login_browser(...) as c2: ...`).
   """

   def __init__(self, user, password, email, company_code=None, headless=False,
                otp_provider=None):
      self.url = "https://www.parceirosantander.com.br/spa-base/landing-page"
      self.user = user or os.getenv("C2_USER")
      self.password = password or os.getenv("C2_PASSWORD")
      self.email = email or os.getenv("C2_EMAIL")
      if not all((self.user, self.password, self.email)):
         raise LoginError("Sem credenciais: passe user/password/email (ou C2_USER/C2_PASSWORD/C2_EMAIL no ambiente).")
      self.company_code = company_code or os.getenv("C2_COMPANY_CODE") or None
      self.headless = headless
      # otp_provider(email)->codigo: substitui a leitura automatica do OTP (Graph).
      # Util pra testar sem GRAPH_* (digita o codigo do e-mail na mao).
      self.otp_provider = otp_provider

      self.playwright = None
      self.browser = None
      self.context = None
      self.page = None
      self.c2_frame = None       # frame com window.DLECC
      self.key = None            # KEY de sessao do DLECC
      self.session = None        # requests.Session
      self.jwt = None            # token rotativo atual
      self.xuid = None
      self.oauth_token = None    # OAuth token do C2 (Bearer do cross.api / cards)
      self.oauth_refresh = None  # OAuth refresh token (renova o access sem 2FA)
      self._req_idx = 0

   # -------------------------------------------------------- context manager
   def __enter__(self):
      return self

   def __exit__(self, *exc):
      self.close()

   # -------------------------------------------------------- 2FA / OTP
   def get_token(self, email):
      """Le o OTP do 2FA. Usa otp_provider se passado; senao le do e-mail via
      get_fve_token / Microsoft Graph (precisa de GRAPH_* no ambiente)."""
      if self.otp_provider:
         return str(self.otp_provider(email)).strip()
      from get_fve_token import fetch_token_simple
      token = fetch_token_simple(
         mailbox=email,
         subject_keyword="Santander, sua segurança em primeiro lugar",
         timeout_seconds=300,
         mark_read=True,
      )
      print("Token encontrado:", token)
      return token

   def close(self):
      for obj, meth in ((self.context, "close"), (self.browser, "close"), (self.playwright, "stop")):
         try:
            if obj:
               getattr(obj, meth)()
         except Exception:
            pass
      self.playwright = self.browser = self.context = self.page = self.c2_frame = None

   def has_session(self):
      return self.session is not None and self.jwt and self.xuid and self.c2_frame is not None

   # -------------------------------------------------------- helpers de login (browser)
   def _set_input(self, locator, value):
      locator.evaluate(
         "(el,val)=>{el.value=val;el.dispatchEvent(new Event('input',{bubbles:true}));"
         "el.dispatchEvent(new Event('change',{bubbles:true}));}", value)

   def _select_login_page(self, timeout=30000):
      end = time() + timeout / 1000
      while time() < end:
         for p in [p for p in self.context.pages if not p.is_closed()]:
            try:
               if "login.santander.com.br" in p.url:
                  self.page = p
                  return
            except Exception:
               pass
         sleep(0.5)
      raise PWTimeout("Pagina de login nao encontrada.")

   def _fill_login_form(self):
      form = self.page.locator("#form").first
      form.wait_for(state="visible", timeout=30000)
      box = form.bounding_box()
      if not box:
         raise PWTimeout("Formulario de login sem area clicavel.")
      form.click(position={"x": box["width"] / 2, "y": box["height"] * 0.35})
      self.page.keyboard.press("Control+A")
      self.page.keyboard.type(str(self.user), delay=20)
      self.page.keyboard.press("Tab")
      self.page.keyboard.type(str(self.password), delay=20)

   def _click_when_enabled(self, locator, timeout=25000):
      """Espera o botao ficar visivel E habilitado, entao clica (com retry).
      Botoes do fluxo (sendButton, Continuar) so habilitam via JS depois de um
      input/selecao - clicar antes disso quebrava com timeout."""
      end = time() + timeout / 1000
      last = None
      while time() < end:
         try:
            locator.wait_for(state="visible", timeout=3000)
            if locator.is_enabled():
               locator.click(timeout=5000)
               return
         except Exception as e:
            last = e
         sleep(0.4)
      raise PWTimeout(f"botao nao habilitou/clicavel a tempo ({last})")

   def _select_factor_email(self, timeout=30000):
      """2FA: seleciona o fator email e clica em Enviar. O sendButton fica disabled
      ate o radio do email ser marcado; reclica o email ate o botao habilitar.
      Casa pelo DOMINIO do e-mail (funciona com e-mail mascarado na tela)."""
      dominio = "@" + (self.email or "").split("@")[-1]
      end = time() + timeout / 1000
      email_opt = self.page.locator(f"xpath=//*[contains(text(), '{dominio}')]").first
      send = self.page.locator("xpath=//button[@id='sendButton']").first
      email_opt.wait_for(state="visible", timeout=timeout)
      while time() < end:
         try:
            email_opt.click(timeout=4000)     # marca o radio do fator email
         except Exception:
            pass
         t2 = time() + 4
         while time() < t2:
            try:
               if send.is_enabled():
                  send.click(timeout=5000)
                  return
            except Exception:
               pass
            sleep(0.3)
      raise PWTimeout("sendButton nao habilitou apos selecionar o fator email")

   def _wait_logged_home(self, timeout=60000):
      target = "https://www.parceirosantander.com.br/spa-base/logged-area/home"
      end = time() + timeout / 1000
      last = []
      while time() < end:
         pages = [p for p in self.context.pages if not p.is_closed()]
         last = [p.url for p in pages]
         for p in pages:
            try:
               if p.url.startswith(target):
                  self.page = p
                  self.page.wait_for_load_state("domcontentloaded", timeout=5000)
                  return
            except Exception:
               pass
         sant = [p for p in pages if "parceirosantander.com.br/spa-base" in p.url
                 and "login.santander.com.br" not in p.url]
         if sant:
            self.page = sant[-1]
            try:
               self.page.wait_for_load_state("domcontentloaded", timeout=2000)
            except Exception:
               pass
         sleep(1)
      raise PWTimeout(f"Home logada nao abriu a tempo. Abas: {last}")

   def _find_c2_frame(self, retries=90):
      # cold-start (chromium frio/maquina lenta) pode passar de 48s
      # isolated_context=False: window.DLECC vive no mundo principal da pagina;
      # o patchright avalia em mundo isolado por padrao (onde seria undefined).
      for _ in range(retries):
         for f in self.page.frames:
            try:
               if f.evaluate("() => typeof window.DLECC", isolated_context=False) == "object":
                  return f
            except Exception:
               pass
         sleep(1)
      return None

   def _capture_token(self, response):
      try:
         if "esbapi.santander.com.br" in response.url:
            h = response.headers or {}
            if h.get("x-access-token"):
               self.jwt = h["x-access-token"]
            if h.get("x-uid"):
               self.xuid = h["x-uid"]
      except Exception:
         pass

   def _abrir_c2_bootstrap(self, bootstrap_doc):
      """Abre o C2 (clica Acessar), roda o bootstrap_doc e captura KEY + token
      rotativo + png-oauth + cookies. Reusado pelo login (1a vez) e pela renovacao
      sem 2FA (renovar). Idempotente nas rotas (telemetria/gateway 1x)."""
      c2 = self.page.locator(
         "xpath=//*[contains(text(), 'PNG ')]/ancestor::dss-product-card//button[contains(text(), 'Acessar')]").first
      c2.wait_for(state="visible", timeout=45000)   # o card PNG demora a montar
      c2.click()
      print("C2 aberto")
      sleep(8)

      # bloqueia telemetria (avanca o seq a cada 5s) - 1x por sessao de browser
      if not getattr(self, "_telemetry_blocked", False):
         for pat in TELEMETRY_PATTERNS:
            try:
               self.context.route(pat, lambda r: r.abort())
            except Exception:
               pass
         self._telemetry_blocked = True

      self.c2_frame = self._find_c2_frame()
      if not self.c2_frame:
         raise LoginError("Frame do C2 (DLECC) nao encontrado.")
      # patch pra capturar a KEY do DLECC (2o arg de encryptToApp)
      self.c2_frame.evaluate(
         "() => { const D=window.DLECC; if(D&&!D.__kp){ window.__KEY=window.__KEY||null;"
         " const o=D.encryptToApp; D.encryptToApp=function(v,k){ if(k&&!window.__KEY)window.__KEY=k;"
         " const b=o.apply(this,arguments);  return b;}; D.__kp=true; } }",
         isolated_context=False)

      # busca o bootstrap_doc pra popular KEY + token rotativo
      frame = self.page.frame_locator("iframe.frame-element")
      inp = frame.locator("input[name='document']")
      inp.wait_for(state="visible", timeout=60000)
      inp.click()
      doc = str(bootstrap_doc)
      bd = doc.zfill(11) if len(doc) <= 11 else doc.zfill(14)
      self._set_input(inp, bd)
      inp.press("Enter")
      print("Bootstrap...")
      sleep(16)

      # re-acha o frame (a busca pode ter recarregado o DLECC) e le a KEY capturada
      self.c2_frame = self._find_c2_frame()
      self.key = self.c2_frame.evaluate("() => window.__KEY", isolated_context=False)
      if not self.key:
         raise LoginError("KEY do DLECC nao capturada.")
      if not (self.jwt and self.xuid):
         # fallback: le do sessionStorage
         for ctx in [self.page] + list(self.page.frames):
            try:
               r = ctx.evaluate("() => { const g=k=>{try{return sessionStorage.getItem(k)}catch(e){return null}};"
                                "return {jwt:g('FVE_jwt')||g('jwt'), xuid:g('FVE_x-uid')||g('x-uid')}; }")
               if r.get("jwt") and r.get("xuid"):
                  self.jwt, self.xuid = r["jwt"], r["xuid"]
                  break
            except Exception:
               pass
      if not (self.jwt and self.xuid):
         raise LoginError("Token rotativo nao capturado.")

      # OAuth access token do C2 (Bearer do cross.api). JWT (~5k) no sessionStorage.
      self.oauth_token = None
      self.oauth_refresh = None
      for ctx in [self.page] + list(self.page.frames):
         try:
            r = ctx.evaluate("""() => {
               const out={acc:'',refr:''};
               try{ for(let i=0;i<sessionStorage.length;i++){
                  const k=sessionStorage.key(i), v=sessionStorage.getItem(k)||'';
                  if(/access.?token/i.test(k) && v.length>out.acc.length) out.acc=v;
                  if(/refresh.?token/i.test(k) && v.length>out.refr.length) out.refr=v;
               } }catch(e){}
               return out;
            }""")
            if r and r.get("acc") and len(r["acc"]) > 3000:
               self.oauth_token = r["acc"]
               self.oauth_refresh = r.get("refr") or None
               break
         except Exception:
            pass

      cookies = {c["name"]: c["value"] for c in self.context.cookies()}
      self.session = requests.Session()
      self.session.cookies.update(cookies)
      print(f"Bootstrap ok (seq inicial capturado, {len(cookies)} cookies).")

   def renovar(self, bootstrap_doc):
      """Renova o png-oauth (expira ~83s) SEM 2FA via reload da pagina no mesmo
      browser. Retorna True se renovou; False se a sessao morreu (chamador refaz
      o login com 2FA)."""
      old = self.oauth_token
      try:
         self.page.reload(wait_until="domcontentloaded", timeout=45000)
         sleep(5)
         if "login.santander.com.br" in (self.page.url or ""):
            print("  renovacao: reload caiu no login (sessao morreu) -> re-login 2FA")
            return False
         self._abrir_c2_bootstrap(str(bootstrap_doc))
      except Exception as e:
         print(f"  renovacao falhou: {str(e)[:50]}")
         return False
      ok = bool(self.oauth_token) and self.oauth_token != old
      print(f'  renovacao sem 2FA: {"OK novo oauth" if ok else "sem oauth novo"}')
      return ok

   def reler_oauth(self):
      """Re-le o png-oauth do sessionStorage (o app faz silent-renew sozinho com
      os timers vivos). Retorna True se renovou, sem reload nem 2FA."""
      old = self.oauth_token
      for ctx in [self.page] + list(self.page.frames):
         try:
            t = ctx.evaluate(
               "() => { let best=''; try{ for(let i=0;i<sessionStorage.length;i++){"
               "const k=sessionStorage.key(i), v=sessionStorage.getItem(k)||'';"
               "if(/access.?token/i.test(k) && v.length>best.length) best=v; } }catch(e){}"
               "return best; }")
            if t and len(t) > 3000 and t != old:
               self.oauth_token = t
               return True
         except Exception:
            pass
      return False

   # -------------------------------------------------------- login (entrada principal)
   def login(self, bootstrap_doc):
      """Login no browser + bootstrap: captura KEY, token rotativo e cookies.
      bootstrap_doc: 1 CPF/CNPJ qualquer, usado so pra gerar a KEY/token."""
      self.close()
      self.jwt = self.xuid = self.key = None
      self._telemetry_blocked = self._gateway_blocked = False
      self.playwright = sync_playwright().start()
      self.browser = self.playwright.chromium.launch(
         headless=self.headless,
         args=["--disable-blink-features=AutomationControlled", "--start-maximized", "--kiosk-printing",
               # mantem os timers do app vivos com a aba em background (silent-renew
               # do oauth roda; senao o Chrome estrangula e o app da erro de auth)
               "--disable-background-timer-throttling",
               "--disable-backgrounding-occluded-windows",
               "--disable-renderer-backgrounding"],
      )
      self.context = self.browser.new_context(no_viewport=True, accept_downloads=True, bypass_csp=True)
      self.context.on("response", self._capture_token)

      self.page = self.context.new_page()
      self.page.goto(self.url, wait_until="domcontentloaded", timeout=60000)
      ap = self.page.locator("xpath=//button[@id='action__access-portal']").first
      ap.wait_for(state="visible", timeout=45000)   # landing lenta em dias de site instavel
      try:
         with self.page.expect_popup(timeout=15000) as pi:
            ap.click()
         self.page = pi.value
         self.page.wait_for_load_state("domcontentloaded", timeout=20000)
      except PWTimeout:
         pages = [p for p in self.context.pages if not p.is_closed()]
         if len(pages) > 1:
            self.page = pages[-1]
         else:
            ap.click()
            self.page.wait_for_load_state("domcontentloaded", timeout=20000)

      self._select_login_page()
      self._fill_login_form()
      btn = self.page.locator("#kc-form-login-btn").first
      try:
         btn.wait_for(state="visible", timeout=10000)
         btn.click()
      except PWTimeout:
         self.page.keyboard.press("Enter")
      sleep(3)
      # 2FA: escolhe o fator email e envia o codigo
      self._select_factor_email(timeout=30000)
      it = self.page.locator("xpath=//input[@id='token']").first
      it.wait_for(state="visible", timeout=30000)
      self._set_input(it, self.get_token(self.email))
      sleep(1)
      cont = self.page.locator("xpath=//button[contains(text(), 'Continuar')]").first
      self._click_when_enabled(cont, timeout=25000)
      self._wait_logged_home(timeout=60000)
      print("Login FVE ok")

      self._abrir_c2_bootstrap(bootstrap_doc)

      if not self.company_code:
         self.company_code = self._descobrir_company_code()
         print(f"company_code do usuario: {self.company_code}")
      return self

   def _descobrir_company_code(self):
      """Le o perfil do usuario e extrai o codigo da empresa/agencia (8 digitos,
      comeca com 0). Fallback: env/default."""
      try:
         r = self.call("GET", "/business-partners-security/v2/users")
         dec = self.decrypt_deep(self._json(r) or {})
         import re as _re
         cands = []

         def walk(o):
            if isinstance(o, dict):
               for k, v in o.items():
                  if isinstance(v, str) and _re.fullmatch(r"0\d{7}", v):
                     cands.append((k, v))
                  walk(v)
            elif isinstance(o, list):
               for v in o:
                  walk(v)
         walk(dec)
         for k, v in cands:
            if _re.search(r"compan|branch|agenc|empres|code", str(k), _re.I):
               return v
         if cands:
            return cands[0][1]
      except Exception:
         pass
      return os.getenv("C2_COMPANY_CODE") or None

   # -------------------------------------------------------- cripto DLECC (roda no browser)
   def enc(self, v):
      """Cifra um valor pelo DLECC (encryptToApp). Retorna o blob (string)."""
      return self.c2_frame.evaluate(
         "(a) => window.DLECC.encryptToApp(String(a.v), a.k)",
         {"v": v, "k": self.key}, isolated_context=False)

   def enc_const(self, v):
      """Cifra com cache pra valores fixos da sessao (o servidor valida o valor
      decifrado, nao o blob, entao reusar o mesmo blob e' seguro)."""
      if not hasattr(self, "_enc_cache"):
         self._enc_cache = {}
      if v not in self._enc_cache:
         self._enc_cache[v] = self.enc(v)
      return self._enc_cache[v]

   def dec(self, blob):
      """Decifra um blob pelo DLECC (decryptFromApp). None em erro."""
      if not blob:
         return None
      try:
         return self.c2_frame.evaluate(
            "(a) => window.DLECC.decryptFromApp(a.v, a.k)",
            {"v": blob, "k": self.key}, isolated_context=False)
      except Exception:
         return None

   def dec_many(self, blobs):
      """Decifra varios blobs em lote (uma chamada ao browser)."""
      if not blobs:
         return []
      return self.c2_frame.evaluate(
         "(a) => a.blobs.map(b => { try { return window.DLECC.decryptFromApp(b, a.k); } catch(e){ return null; } })",
         {"blobs": list(blobs), "k": self.key}, isolated_context=False)

   def decrypt_deep(self, obj):
      """Decifra recursivamente todos os blobs (strings-folha) de um dict/list,
      em um unico lote. Ideal pra decifrar uma resposta JSON inteira do C2."""
      leaves = []

      def collect(o):
         if isinstance(o, dict):
            for v in o.values():
               collect(v)
         elif isinstance(o, list):
            for v in o:
               collect(v)
         elif isinstance(o, str) and o:
            leaves.append(o)

      collect(obj)
      if not leaves:
         return obj
      dec = self.dec_many(leaves)
      mp = {}
      for a, b in zip(leaves, dec):
         mp.setdefault(a, b)

      def rebuild(o):
         if isinstance(o, dict):
            return {k: rebuild(v) for k, v in o.items()}
         if isinstance(o, list):
            return [rebuild(v) for v in o]
         if isinstance(o, str) and mp.get(o) is not None:
            return mp[o]
         return o

      return rebuild(obj)

   # -------------------------------------------------------- request autenticado (token rotativo)
   def call(self, method, path, body=None):
      """Request autenticado no esbapi com o token rotativo. O proximo token vem
      nos headers da resposta e e' guardado sozinho. `path` comeca com '/'."""
      self._req_idx += 1
      url = f"{ESB}{path}{'&' if '?' in path else '?'}gw-app-key={GW}"
      bearer = "Bearer " + base64.b64encode(f"{self.xuid}:{self.jwt}".encode()).decode()
      headers = {
         "Authorization": bearer,
         "User-Agent": UA,
         "Referer": "https://www.parceirosantander.com.br/",
         "Accept": "application/json, text/plain, */*",
         "Content-Type": "application/json",
         "x-app-request-id": str(1000000000000000 + self._req_idx),
         "x-global-request-id": f"00000000-0000-0000-0000-{self._req_idx:012d}",
      }
      r = self.session.request(method, url, headers=headers, json=body, timeout=30)
      if r.headers.get("x-access-token"):
         self.jwt = r.headers["x-access-token"]
      if r.headers.get("x-uid"):
         self.xuid = r.headers["x-uid"]
      return r

   @staticmethod
   def _json(r):
      try:
         return r.json()
      except Exception:
         return None
