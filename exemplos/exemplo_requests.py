"""Exemplo: login_requests (variante 100% requests, sem cifra DLECC).

    python exemplo_requests.py                # OTP automatico (GRAPH_* no .env)
    python exemplo_requests.py --otp-manual   # digita o codigo do e-mail na mao

Precisa de C2_USER, C2_PASSWORD, C2_EMAIL no .env (ou no ambiente).
Requer Node.js no PATH (a cripto DLECC desta variante roda em Node).
"""
import os
import sys

from dotenv import load_dotenv

from c2_login import login_requests

load_dotenv()


def otp_manual(email):
    return input(f"Digite o codigo OTP enviado para {email}: ").strip()


def main():
    user = os.getenv("C2_USER")
    password = os.getenv("C2_PASSWORD")
    email = os.getenv("C2_EMAIL")
    if not all((user, password, email)):
        sys.exit("Defina C2_USER, C2_PASSWORD e C2_EMAIL no .env")

    otp = otp_manual if "--otp-manual" in sys.argv else None
    fve = login_requests(user, password, email, otp_provider=otp)

    print("OK - login concluido")
    print("access_token (len):", len(fve.access_token or ""))
    print("refresh_token:", "sim" if fve.refresh_token else "nao")

    # fve.session e' uma requests.Session autenticada - use nos seus requests:
    #   r = fve.session.get("https://.../algum/endpoint")
    print("sessao pronta em fve.session")


if __name__ == "__main__":
    main()
