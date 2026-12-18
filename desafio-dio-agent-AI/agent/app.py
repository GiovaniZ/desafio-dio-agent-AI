import hashlib
import hmac
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path


DB_PATH = Path(__file__).with_name("banco_de_dados.db")
_ITERACOES_PBKDF2 = 600_000
_TAMANHO_SALT = 16
_TAMANHO_HASH = 32
_SALT_FALSO = b"DIO-Agent-login-check"


def _validar_usuario(usuario):
    if not isinstance(usuario, str):
        raise ValueError("O usuário deve ser texto.")

    usuario = usuario.strip()
    if not usuario or len(usuario) > 128:
        raise ValueError("O usuário deve ter entre 1 e 128 caracteres.")

    return usuario


def _validar_senha(senha):
    if not isinstance(senha, str) or not senha or len(senha) > 1024:
        raise ValueError("A senha deve ter entre 1 e 1024 caracteres.")

    return senha


def gerar_hash_senha(senha):
    """Gera hash PBKDF2 com salt aleatório para armazenar no banco."""
    senha = _validar_senha(senha)
    salt = secrets.token_bytes(_TAMANHO_SALT)
    hash_derivado = hashlib.pbkdf2_hmac(
        "sha256",
        senha.encode("utf-8"),
        salt,
        _ITERACOES_PBKDF2,
        dklen=_TAMANHO_HASH,
    )
    return f"pbkdf2_sha256${_ITERACOES_PBKDF2}${salt.hex()}${hash_derivado.hex()}"


def _verificar_hash_senha(senha, hash_armazenado):
    try:
        algoritmo, iteracoes_texto, salt_hex, hash_hex = hash_armazenado.split("$")
        iteracoes = int(iteracoes_texto)
        salt = bytes.fromhex(salt_hex)
        hash_esperado = bytes.fromhex(hash_hex)
    except (AttributeError, TypeError, ValueError):
        return False

    if (
        algoritmo != "pbkdf2_sha256"
        or not _ITERACOES_PBKDF2 <= iteracoes <= 2_000_000
        or len(salt) != _TAMANHO_SALT
        or len(hash_esperado) != _TAMANHO_HASH
    ):
        return False

    hash_calculado = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, iteracoes, dklen=_TAMANHO_HASH
    )
    return hmac.compare_digest(hash_calculado, hash_esperado)


def inicializar_banco():
    """Cria a tabela para contas novas; não migra automaticamente tabelas antigas."""
    with closing(sqlite3.connect(DB_PATH)) as conexao:
        with conexao:
            conexao.execute(
                """
                CREATE TABLE IF NOT EXISTS usuarios (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL
                )
                """
            )


def criar_usuario(usuario, senha):
    """Cria uma conta armazenando apenas o hash da senha."""
    usuario = _validar_usuario(usuario)
    hash_senha = gerar_hash_senha(senha)

    with closing(sqlite3.connect(DB_PATH)) as conexao:
        with conexao:
            conexao.execute(
                "INSERT INTO usuarios (username, password_hash) VALUES (?, ?)",
                (usuario, hash_senha),
            )


def fazer_login(usuario, senha):
    try:
        usuario = _validar_usuario(usuario)
        senha = _validar_senha(senha)
    except ValueError:
        return "Acesso Negado."

    with closing(sqlite3.connect(DB_PATH)) as conexao:
        resultado = conexao.execute(
            "SELECT password_hash FROM usuarios WHERE username = ? LIMIT 1",
            (usuario,),
        ).fetchone()

    if resultado is None:
        # Mantém um custo semelhante ao de verificar uma conta existente.
        hashlib.pbkdf2_hmac(
            "sha256", senha.encode("utf-8"), _SALT_FALSO, _ITERACOES_PBKDF2
        )
        return "Acesso Negado."

    if _verificar_hash_senha(senha, resultado[0]):
        return "Acesso Permitido!"

    return "Acesso Negado."