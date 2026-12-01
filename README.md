# c2_login

Login no **Portal C2 (Santander FVE)** para robôs. Uma lib, **duas variantes** —
cada robô importa a que precisa:

| Variante | O que devolve | Use quando |
|---|---|---|
| `login_requests(...)` | uma `requests.Session` autenticada | o robô **não** cifra payloads (endpoints C2 que não exigem DLECC). Mais leve: fecha o browser depois de logar. |
| `login_browser(...)` | um `C2Browser` com browser **vivo** + `.session` + `.enc()/.dec()` | o robô **precisa** cifrar/decifrar com o **DLECC** (a cripto do C2 que só roda dentro do navegador). O browser fica **aberto**. |

> **Como decidir rápido:** seu robô manda valores cifrados pro C2 (CPF/CNPJ dentro de
> `encryptToApp`, respostas que vêm como blobs)? → `login_browser`. Só precisa de uma
> sessão logada pra bater num endpoint comum? → `login_requests`.

---

## Por que abre um Chromium (não é "sem browser")

A **Akamai Bot Manager** barra o POST de `authenticate` com **403 "Access Denied"**
mesmo em request com TLS/JA3 de Chrome. O único caminho que passa é **um Chromium
real** via **patchright** (fork do Playwright que corrige o vazamento de
`Runtime.enable` que a Akamai usa pra detectar automação). **Playwright puro = 403;
patchright 1.64 = passa.** (O 1.48 **não** passa.)

- `login_requests`: usa o Chromium só pros POST do host de login; o resto é requests.
- `login_browser`: mantém o Chromium aberto porque o `window.DLECC` roda nele.

---

## Requisitos

- **Python 3.9+** — patchright 1.64 **não roda no 3.8** (não existe build forte pro 3.8).
- **Chromium do patchright**: `python -m patchright install chromium`
- **Node.js no PATH** — **só** para `login_requests` (a cripto DLECC dessa variante
  roda em Node). `login_browser` **não** precisa de Node.
- **(Linux headless)** `python -m patchright install --with-deps chromium` + xvfb.

## Instalação

No venv do robô (Python 3.9+):

```bash
pip install git+https://github.com/rbaminde/login_c2_python.git@v0.1.0
python -m patchright install chromium
```

Credenciais via `.env` (ou variáveis de ambiente) — veja `.env.exemplo`:

```
C2_USER=000.000.000-00
C2_PASSWORD=sua_senha
C2_EMAIL=pessoa@empresa.com
# OTP automático do 2FA (Microsoft Graph). Sem isto, passe otp_provider.
GRAPH_TENANT_ID=...
GRAPH_CLIENT_ID=...
GRAPH_CLIENT_SECRET=...
```

---

## Testar antes de versionar (máquina local, Python 3.9+)

Sem criar repo e sem expor segredos (o `.env` fica no `.gitignore`):

```powershell
powershell -ExecutionPolicy Bypass -File .\teste_local.ps1
# preencha o .env (C2_USER/C2_PASSWORD/C2_EMAIL), depois:
.\.venv\Scripts\python.exe exemplos\exemplo_browser.py --otp-manual
```

`teste_local.ps1` cria um venv 3.9+, instala a lib **em modo editável** da pasta
local (não do git) só com as deps da variante browser, baixa o Chromium e gera o
`.env`. `--otp-manual` dispensa as credenciais do Graph (você digita o código do
e-mail). Se o Chromium logar e imprimir o `enc/dec`, o login passou pelo Akamai.

## `login_requests` — sessão autenticada

```python
from c2_login import login_requests

fve = login_requests(user, password, email)   # OTP automático via Graph
# ou OTP manual:
# fve = login_requests(user, password, email, otp_provider=lambda e: input(f"OTP {e}: "))

sess = fve.session            # requests.Session autenticada (cookies + tokens)
tok  = fve.access_token       # OAuth access token
r = sess.get("https://.../endpoint")
```

**Assinatura:** `login_requests(user, password, email, impersonate="chrome", otp_provider=None, env_file=None)`
- `otp_provider(email) -> codigo`: substitui a leitura automática do OTP (ex.: digitar na mão).
- `env_file`: caminho de um `.env` a carregar.

**Retorno** (instância `LoginFVERequests`): `.session`, `.access_token`, `.refresh_token`.

---

## `login_browser` — browser vivo + DLECC

```python
from c2_login import login_browser

# bootstrap_doc: um CPF/CNPJ QUALQUER, só pra gerar a KEY/token (não precisa ser alvo real)
with login_browser(user, password, email, bootstrap_doc="00000000000") as c2:
    blob = c2.enc("12345678900")          # cifra um valor pelo DLECC
    valor = c2.dec(blob)                  # decifra

    r = c2.call("POST", "/algum/endpoint", body={"doc": c2.enc("12345678900")})
    dados = c2.decrypt_deep(r.json())     # decifra a resposta inteira de uma vez
# ao sair do "with", o browser fecha sozinho
```

**Assinatura:** `login_browser(user, password, email, bootstrap_doc, company_code=None, headless=False, otp_provider=None)`
- `bootstrap_doc` (**obrigatório**): CPF/CNPJ qualquer; dispara a 1ª cifra pra capturar a KEY.
- `company_code`: se `None`, tenta descobrir do perfil do usuário.
- `headless=False`: Chromium **visível** (recomendado; headless é mais detectável).
- `otp_provider(email) -> codigo`: substitui a leitura automática do OTP (Graph).
  Sem isso, precisa de `GRAPH_*` no ambiente. Ex.: `otp_provider=lambda e: input(f"OTP {e}: ")`.

**Retorno** (instância `C2Browser`):

| Membro | O que é |
|---|---|
| `.session` | `requests.Session` autenticada (cookies do C2) |
| `.key` | KEY de sessão do DLECC |
| `.jwt` / `.xuid` | token rotativo (renova sozinho a cada `.call()`) |
| `.company_code` | código da empresa do usuário FVE |
| `.oauth_token` / `.oauth_refresh` | OAuth do C2 (cross.api / cards) |
| `.enc(v)` | cifra um valor → blob (string) |
| `.enc_const(v)` | igual, com cache (valores fixos da sessão) |
| `.dec(blob)` | decifra um blob → valor (None em erro) |
| `.dec_many(blobs)` | decifra vários blobs numa chamada |
| `.decrypt_deep(obj)` | decifra recursivamente todo um dict/list (resposta JSON inteira) |
| `.call(method, path, body=None)` | request autenticado no esbapi; `path` começa com `/`; o token rotativo se renova sozinho |
| `.renovar(bootstrap_doc)` | renova o oauth **sem** 2FA (reload). `True`=ok, `False`=sessão morreu (refaça login) |
| `.reler_oauth()` | pega o oauth novo do silent-renew (sem reload nem 2FA) |
| `.has_session()` | sessão válida? |
| `.close()` | fecha o browser |

> ⚠️ **O browser PRECISA ficar aberto** enquanto você usar `enc/dec/decrypt_deep`
> (eles executam o `window.DLECC` na página). Use o `with` ou chame `.close()` só no fim.

---

## Para o Claude do robô (integração)

Ao plugar isto num robô, siga:

1. **Escolha a variante pela necessidade de cifra** (tabela no topo). Se você vê o robô
   montando payloads com valores cifrados ou recebendo blobs, é `login_browser`.
2. **Python 3.9+ obrigatório.** Se o venv do robô é 3.8 (comum nos robôs antigos),
   crie um venv novo com 3.9+ — patchright 1.64 não existe pro 3.8, e o 1.48 não
   passa no Akamai.
3. **Instale o Chromium do patchright** (`python -m patchright install chromium`). Sem
   isso o `.launch` falha com "Executable doesn't exist".
4. **Isolar o browser (opcional):** se a máquina já tem `PLAYWRIGHT_BROWSERS_PATH` global
   (compartilhado com outros robôs), aponte um local só do robô **antes** de importar a
   lib: `os.environ["PLAYWRIGHT_BROWSERS_PATH"] = "<pasta_do_robo>/pw_browser"`, e instale
   o chromium com essa mesma variável setada.
5. **`login_requests` precisa de Node.js** no PATH; `login_browser` não.
6. **Erros:** ambas levantam `c2_login.LoginError` (subclasse de `RuntimeError`). Trate:
   ```python
   from c2_login import login_browser, LoginError
   try:
       c2 = login_browser(...)
   except LoginError as e:
       ...  # credenciais, Akamai, DLECC não achado, token não capturado
   ```
7. **Cold-start lento:** a 1ª execução baixa/esquenta o Chromium; o `login_browser` já
   espera até ~90s pelo frame DLECC. Em máquina lenta (ex.: Server 2016) isso é normal.

---

## O que esta lib NÃO faz

Só o **login + bootstrap**. Coleta, parse, regras de negócio e banco são de cada robô.
A lib entrega a sessão (e, na variante browser, as funções de cifra) — você segue daí.

A variante `login_browser` foi extraída do robô `c2_hibrido` (pagamentos), que continua
funcionando sozinho; esta lib é para **novos** robôs reusarem o mesmo login.
