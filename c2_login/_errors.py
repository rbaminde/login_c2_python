"""Excecao compartilhada pelas duas variantes (sem dependencias pesadas)."""


class LoginError(RuntimeError):
   """Falha de uma etapa, sem expor credenciais, cookies ou tokens no erro."""
