"""c2_login - login no Portal C2 (Santander FVE) para robos.

Duas variantes, escolha pela necessidade do robo:

  login_requests(...)  -> so uma requests.Session autenticada.
                          Use quando o robo NAO cifra payloads (endpoints que
                          nao exigem DLECC). Mais leve: fecha o browser apos logar.

  login_browser(...)   -> browser VIVO + .session + .enc()/.dec() (DLECC).
                          Use quando o robo PRECISA cifrar/decifrar com o DLECC
                          (o window.DLECC roda no browser, que fica aberto).

Veja o README.md para a tabela de decisao e exemplos completos.
"""
from ._errors import LoginError

# Imports preguicosos: `import c2_login` nao puxa as deps das duas variantes.
# login_requests carrega bs4/curl_cffi (+Node em runtime); login_browser carrega
# patchright/playwright. Cada robo instala/usa so o que a sua variante precisa.


def login_requests(user, password, email, impersonate="chrome",
                   otp_provider=None, env_file=None):
    """Login C2 100% via requests. Retorna uma LoginFVERequests ja logada.

    Use quando: o robo so precisa de uma sessao autenticada (cookies/tokens) pra
    bater em endpoints do C2 que NAO exigem cifra DLECC.

    Retorno (a instancia):
      .session        requests.Session autenticada (cookies + tokens)
      .access_token   OAuth access token
      .refresh_token  OAuth refresh token

    impersonate="chrome" usa patchright (Chromium) so pra passar a Akamai no POST
    de login - unico caminho que funciona. otp_provider(email)->codigo substitui a
    busca automatica do OTP (ex.: digitar na mao). env_file: caminho de um .env.
    """
    from .login import LoginFVERequests
    fve = LoginFVERequests(user=user, password=password, email=email,
                           impersonate=impersonate, otp_provider=otp_provider,
                           env_file=env_file)
    fve.login()
    return fve


def login_browser(user, password, email, bootstrap_doc, company_code=None,
                  headless=False, otp_provider=None):
    """Login C2 com browser vivo + bootstrap DLECC. Retorna um C2Browser logado.

    Use quando: o robo PRECISA cifrar/decifrar valores com o DLECC (a cripto do
    C2 que so roda dentro do navegador). O browser CONTINUA ABERTO - feche com
    .close() no fim, ou use como context manager (`with login_browser(...) as c2`).

    bootstrap_doc: um CPF/CNPJ qualquer (so pra gerar a KEY e o token; nao precisa
    ser um alvo real). company_code: opcional; se None, tenta descobrir sozinho.
    headless=False abre o Chromium visivel (recomendado; headless e' mais detectavel).

    Retorno (a instancia C2Browser):
      .session        requests.Session autenticada
      .key            KEY de sessao do DLECC
      .jwt / .xuid    token rotativo (renova sozinho a cada .call())
      .company_code   codigo da empresa do usuario FVE
      .enc(v)/.dec(b) cifra/decifra um valor pelo DLECC (roda no browser)
      .dec_many(bs)   decifra varios blobs em lote
      .decrypt_deep(o) decifra recursivamente um dict/list inteiro
      .call(m,path,b) request autenticado no esbapi com token rotativo
      .renovar(doc)   renova o oauth sem 2FA (reload); .reler_oauth() silent-renew
      .close()        fecha o browser
    """
    from .browser_login import C2Browser
    c2 = C2Browser(user=user, password=password, email=email,
                   company_code=company_code, headless=headless,
                   otp_provider=otp_provider)
    c2.login(bootstrap_doc)
    return c2


def __getattr__(name):
    # acesso preguicoso as classes: `from c2_login import C2Browser` sem puxar
    # as deps no momento do `import c2_login`.
    if name == "C2Browser":
        from .browser_login import C2Browser
        return C2Browser
    if name == "LoginFVERequests":
        from .login import LoginFVERequests
        return LoginFVERequests
    raise AttributeError(f"module 'c2_login' has no attribute '{name}'")


__all__ = [
    "login_requests", "login_browser",
    "LoginFVERequests", "C2Browser", "LoginError",
]
