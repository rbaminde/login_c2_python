"""Exemplo: login_browser (browser vivo + cifra/decifra DLECC).

    python exemplo_browser.py

Precisa de C2_USER, C2_PASSWORD, C2_EMAIL no .env (ou no ambiente) e do
Chromium do patchright (python -m patchright install chromium).

O browser fica ABERTO ate o .close() - enc()/dec() rodam dentro dele.
"""
import os
import sys

from dotenv import load_dotenv

from c2_login import login_browser

load_dotenv()


def main():
    user = os.getenv("C2_USER")
    password = os.getenv("C2_PASSWORD")
    email = os.getenv("C2_EMAIL")
    if not all((user, password, email)):
        sys.exit("Defina C2_USER, C2_PASSWORD e C2_EMAIL no .env")

    # bootstrap_doc: um CPF/CNPJ qualquer, so pra gerar a KEY/token do DLECC.
    bootstrap_doc = os.getenv("C2_BOOTSTRAP_DOC", "00000000000")

    # --otp-manual: digita o codigo do e-mail na mao (dispensa GRAPH_* no .env)
    otp = (lambda e: input(f"Digite o codigo OTP enviado para {e}: ").strip()) \
        if "--otp-manual" in sys.argv else None

    # context manager garante o .close() do browser no fim
    with login_browser(user, password, email, bootstrap_doc, otp_provider=otp) as c2:
        print("OK - login + bootstrap DLECC")
        print("company_code:", c2.company_code)
        print("cookies na sessao:", len(c2.session.cookies))

        # enc: cifra um valor para MANDAR ao servidor (roda no browser).
        blob = c2.enc("12345678900")
        print("enc ->", blob[:40], "...")

        # dec serve para a RESPOSTA do servidor, nao para o proprio enc:
        # encryptToApp/decryptFromApp sao direcionais, entao dec(enc(x)) NAO fecha
        # (isso e' normal, nao e' erro). Prova real: um GET autenticado + decrypt_deep.
        r = c2.call("GET", "/business-partners-security/v2/users")
        raw = r.json() if r.ok else {}
        data = c2.decrypt_deep(raw)

        def _leaves(o):
            if isinstance(o, dict):
                for v in o.values():
                    yield from _leaves(v)
            elif isinstance(o, list):
                for v in o:
                    yield from _leaves(v)
            elif isinstance(o, str):
                yield o

        antes = list(_leaves(raw))
        depois = list(_leaves(data))
        # quantos blobs mudaram apos decifrar (= foram decifrados). NAO imprime conteudo.
        decifrados = sum(1 for a, b in zip(antes, depois) if a != b)
        print(f"dec em resposta real: {decifrados}/{len(antes)} blobs decifrados",
              "OK" if decifrados else "FALHOU")

        # uso tipico no robo:
        #   r = c2.call("POST", "/algum/endpoint", body={"campo": c2.enc("valor")})
        #   dados = c2.decrypt_deep(r.json())   # decifra a resposta inteira


if __name__ == "__main__":
    main()
