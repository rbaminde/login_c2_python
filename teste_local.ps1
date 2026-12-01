# Testa a lib c2_login nesta maquina (precisa Python 3.9+; aqui tem 3.11).
# NAO versiona nada, NAO expoe .env. Instala a lib em modo editavel da pasta local.
# Instala so as deps da variante BROWSER (login_browser) - a que passa o Akamai.
#
#   powershell -ExecutionPolicy Bypass -File .\teste_local.ps1
#   # depois preencha o .env e rode:
#   .\.venv\Scripts\python.exe exemplos\exemplo_browser.py --otp-manual
$ErrorActionPreference = "Stop"
Set-Location -Path (Split-Path -Parent $MyInvocation.MyCommand.Definition)

# 1. venv com Python 3.11 (ou outro 3.9+)
$py = $null
foreach ($v in @("3.12","3.11","3.10","3.9")) {
    try { & py "-$v" --version *> $null; if ($LASTEXITCODE -eq 0) { $py = @("py","-$v"); break } } catch {}
}
if (-not $py) { Write-Error "Precisa de Python 3.9+ (patchright 1.64 nao roda no 3.8)."; exit 1 }
Write-Host "Usando: $($py -join ' ')"
if (Test-Path ".\.venv") { Remove-Item -Recurse -Force ".\.venv" }
& $py[0] $py[1] -m venv ".venv"
$vpy = ".\.venv\Scripts\python.exe"

# 2. So as deps do login_browser (requests + playwright + patchright).
#    Import preguicoso: nao precisa de bs4/curl_cffi/Node/get_fve_token pra testar
#    o browser com --otp-manual.
& $vpy -m pip install --upgrade pip
& $vpy -m pip install requests python-dotenv "playwright==1.64.1" "patchright==1.64.4" `
    "get_fve_token @ git+https://github.com/rbaminde/get_fve_token.git@v0.1.0"
& $vpy -m pip install -e . --no-deps

# 3. Chromium do patchright
& $vpy -m patchright install chromium

# 4. .env local (nao versionado) a partir do exemplo, se ainda nao existir
if (-not (Test-Path ".\.env")) { Copy-Item ".env.exemplo" ".env"; Write-Host "`nCriado .env - PREENCHA C2_USER/C2_PASSWORD/C2_EMAIL antes de testar." }

Write-Host "`nOK. Para testar o login do C2 (digita o OTP do e-mail na mao):"
Write-Host "  .\.venv\Scripts\python.exe exemplos\exemplo_browser.py --otp-manual"
