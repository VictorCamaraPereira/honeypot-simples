#!/usr/bin/env python3
"""
Honeypot simples educacional.

Servicos falsos (SSH, HTTP e Telnet) que nao dao acesso a nada de verdade.
Eles so escutam, fingem ser um servico normal e anotam quem tentou entrar,
com qual usuario e quais comandos tentou rodar. A senha nunca e gravada
em texto puro: no log ela aparece mascarada.

Uso:
    python honeypot.py servir
    python honeypot.py relatorio
    python honeypot.py dashboard

Por padrao escuta so em 127.0.0.1 (o proprio computador).
Use somente na sua rede ou numa rede com autorizacao expressa.
"""

import argparse
import json
import socket
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote_plus

HOST_PADRAO = "127.0.0.1"
PORTAS_PADRAO = {"ssh": 2222, "http": 8080, "telnet": 2323}
LOG_PADRAO = Path(__file__).resolve().parent / "logs" / "eventos.jsonl"
TIMEOUT_CONEXAO = 15  # segundos esperando o visitante falar algo


def mascarar(senha: str) -> str:
    """Nunca grava a senha de verdade. So o tamanho dela."""
    if not senha:
        return ""
    return f"*** ({len(senha)} caracteres)"


def agora() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class Registro:
    """Grava cada evento como uma linha JSON no arquivo de log."""

    def __init__(self, caminho: Path):
        self.caminho = Path(caminho)
        self.caminho.parent.mkdir(parents=True, exist_ok=True)
        self._trava = threading.Lock()

    def anotar(self, servico, ip, porta_origem, evento, usuario="",
               senha="", comando="", detalhe=""):
        linha = {
            "quando": agora(),
            "servico": servico,
            "ip": ip,
            "porta_origem": porta_origem,
            "evento": evento,
            "usuario": usuario,
            "senha_mascarada": mascarar(senha),
            "comando": comando,
            "detalhe": detalhe,
        }
        with self._trava:
            with self.caminho.open("a", encoding="utf-8") as arq:
                arq.write(json.dumps(linha, ensure_ascii=False) + "\n")
        return linha


def ler_linha(conexao: socket.socket, limite=1024) -> str:
    """Le uma linha do visitante, sem deixar ele mandar texto infinito."""
    dados = b""
    while not dados.endswith(b"\n") and len(dados) < limite:
        pedaco = conexao.recv(256)
        if not pedaco:
            break
        dados += pedaco
    return dados.decode("utf-8", errors="replace").strip()


def enviar(conexao: socket.socket, texto: str) -> None:
    conexao.sendall(texto.encode("utf-8", errors="replace"))


# --------------------------------------------------------------------------
# Servicos falsos. Nenhum deles executa comando de verdade.
# --------------------------------------------------------------------------

def atender_ssh(conexao, endereco, registro: Registro):
    ip, porta = endereco[0], endereco[1]
    registro.anotar("ssh", ip, porta, "conexao")
    # Banner igual ao de um SSH de verdade: e a primeira coisa que ele manda.
    enviar(conexao, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n")
    primeira = ler_linha(conexao)
    if primeira.startswith("SSH-"):
        # Cliente SSH de verdade se apresentou. Anota a versao dele e
        # encerra: aqui nao tem criptografia de verdade, e de proposito.
        registro.anotar("ssh", ip, porta, "cliente_ssh", detalhe=primeira[:120])
        enviar(conexao, "Permission denied, please try again.\r\n")
        return
    # Quem conectou na mao (nc/telnet) cai no login falso.
    usuario = primeira
    if not usuario:
        enviar(conexao, "login: ")
        usuario = ler_linha(conexao)
    enviar(conexao, "Password: ")
    senha = ler_linha(conexao)
    registro.anotar("ssh", ip, porta, "tentativa_login",
                    usuario=usuario[:64], senha=senha)
    enviar(conexao, "Permission denied, please try again.\r\n")


RESPOSTAS_FALSAS = {
    "whoami": "admin",
    "id": "uid=1000(admin) gid=1000(admin) grupos=1000(admin)",
    "pwd": "/home/admin",
    "ls": "documentos  backup.zip  notas.txt",
    "uname -a": "Linux servidor 5.15.0 x86_64 GNU/Linux",
    "cat notas.txt": "lembrar de trocar a senha do roteador",
}


def atender_telnet(conexao, endereco, registro: Registro):
    ip, porta = endereco[0], endereco[1]
    registro.anotar("telnet", ip, porta, "conexao")
    enviar(conexao, "Ubuntu 22.04 LTS\r\nlogin: ")
    usuario = ler_linha(conexao)
    enviar(conexao, "Password: ")
    senha = ler_linha(conexao)
    registro.anotar("telnet", ip, porta, "tentativa_login",
                    usuario=usuario[:64], senha=senha)
    # Fingimos que entrou, pra ver o que a pessoa tentaria fazer.
    enviar(conexao, f"\r\nBem-vindo, {usuario[:32] or 'visitante'}.\r\n$ ")
    for _ in range(20):  # no maximo 20 comandos por conexao
        comando = ler_linha(conexao)
        if not comando:
            break
        registro.anotar("telnet", ip, porta, "comando",
                        usuario=usuario[:64], comando=comando[:200])
        if comando in ("exit", "logout", "quit"):
            enviar(conexao, "logout\r\n")
            break
        resposta = RESPOSTAS_FALSAS.get(comando, f"{comando.split()[0]}: comando nao encontrado")
        enviar(conexao, resposta + "\r\n$ ")


PAGINA_LOGIN = """<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<title>Painel de Administracao</title></head>
<body><h1>Painel de Administracao</h1>
<form method="POST" action="/login">
<label>Usuario <input name="usuario"></label><br>
<label>Senha <input name="senha" type="password"></label><br>
<button type="submit">Entrar</button></form>
</body></html>"""


def atender_http(conexao, endereco, registro: Registro):
    ip, porta = endereco[0], endereco[1]
    dados = b""
    conexao.settimeout(5)
    try:
        while b"\r\n\r\n" not in dados and len(dados) < 16384:
            pedaco = conexao.recv(4096)
            if not pedaco:
                break
            dados += pedaco
        cabecalho, _, corpo = dados.partition(b"\r\n\r\n")
        # Se veio corpo (POST), le o resto conforme o Content-Length.
        tamanho = 0
        for linha in cabecalho.decode("utf-8", errors="replace").splitlines():
            if linha.lower().startswith("content-length:"):
                tamanho = int(linha.split(":", 1)[1].strip() or 0)
        while len(corpo) < tamanho and len(corpo) < 16384:
            pedaco = conexao.recv(4096)
            if not pedaco:
                break
            corpo += pedaco
    except (socket.timeout, ValueError):
        pass

    texto = dados.decode("utf-8", errors="replace")
    primeira = texto.splitlines()[0] if texto.splitlines() else ""
    partes = primeira.split()
    metodo = partes[0] if partes else "?"
    caminho = partes[1] if len(partes) > 1 else "/"
    agente = ""
    for linha in texto.splitlines():
        if linha.lower().startswith("user-agent:"):
            agente = linha.split(":", 1)[1].strip()[:120]

    usuario = senha = ""
    if metodo == "POST":
        campos = parse_qs(corpo.decode("utf-8", errors="replace"))
        usuario = (campos.get("usuario") or campos.get("username") or [""])[0]
        senha = (campos.get("senha") or campos.get("password") or [""])[0]
        registro.anotar("http", ip, porta, "tentativa_login",
                        usuario=usuario[:64], senha=senha,
                        comando=f"{metodo} {caminho}"[:200], detalhe=agente)
        corpo_resp = "<h1>Usuario ou senha invalidos.</h1>" + PAGINA_LOGIN
        status = "401 Unauthorized"
    else:
        registro.anotar("http", ip, porta, "visita",
                        comando=f"{metodo} {caminho}"[:200], detalhe=agente)
        corpo_resp = PAGINA_LOGIN
        status = "200 OK"

    resposta = (
        f"HTTP/1.1 {status}\r\n"
        "Server: Apache/2.4.52 (Ubuntu)\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(corpo_resp.encode('utf-8'))}\r\n"
        "Connection: close\r\n\r\n" + corpo_resp
    )
    enviar(conexao, resposta)


ATENDENTES = {"ssh": atender_ssh, "http": atender_http, "telnet": atender_telnet}


class Honeypot:
    """Sobe os tres servicos falsos, cada um numa thread."""

    def __init__(self, host=HOST_PADRAO, portas=None, log=LOG_PADRAO):
        self.host = host
        self.portas_pedidas = dict(PORTAS_PADRAO if portas is None else portas)
        self.registro = Registro(Path(log))
        self._servidores = {}
        self._threads = []
        self._rodando = False

    @property
    def portas(self):
        """Portas reais (importante quando pedimos a porta 0 nos testes)."""
        return {nome: srv.getsockname()[1]
                for nome, srv in self._servidores.items()}

    def iniciar(self):
        self._rodando = True
        for nome, porta in self.portas_pedidas.items():
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.host, porta))
            srv.listen(16)
            srv.settimeout(0.5)
            self._servidores[nome] = srv
            t = threading.Thread(target=self._escutar, args=(nome, srv),
                                 daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def _escutar(self, nome, srv):
        while self._rodando:
            try:
                conexao, endereco = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._atender,
                             args=(nome, conexao, endereco),
                             daemon=True).start()

    def _atender(self, nome, conexao, endereco):
        try:
            conexao.settimeout(TIMEOUT_CONEXAO)
            ATENDENTES[nome](conexao, endereco, self.registro)
        except (OSError, socket.timeout):
            pass
        finally:
            try:
                conexao.close()
            except OSError:
                pass

    def parar(self):
        self._rodando = False
        for srv in self._servidores.values():
            try:
                srv.close()
            except OSError:
                pass


# --------------------------------------------------------------------------
# Relatorio / dashboard no terminal
# --------------------------------------------------------------------------

def ler_eventos(caminho: Path):
    caminho = Path(caminho)
    if not caminho.exists():
        return []
    eventos = []
    for linha in caminho.read_text(encoding="utf-8").splitlines():
        linha = linha.strip()
        if linha:
            try:
                eventos.append(json.loads(linha))
            except json.JSONDecodeError:
                continue
    return eventos


def barra(quantidade: int, maior: int, largura=30) -> str:
    if maior <= 0:
        return ""
    return "#" * max(1, round(largura * quantidade / maior))


def montar_relatorio(eventos) -> str:
    if not eventos:
        return ("Nenhum evento registrado ainda.\n"
                "Rode `python honeypot.py servir`, tente entrar num servico "
                "falso e depois rode o relatorio de novo.")

    por_servico = Counter(e["servico"] for e in eventos)
    por_ip = Counter(e["ip"] for e in eventos)
    logins = [e for e in eventos if e["evento"] == "tentativa_login"]
    usuarios = Counter(e["usuario"] for e in logins if e["usuario"])
    comandos = Counter(e["comando"] for e in eventos if e.get("comando"))

    linhas = [
        "=" * 58,
        "  HONEYPOT - RELATORIO",
        "=" * 58,
        f"Eventos no total ....... {len(eventos)}",
        f"Tentativas de login .... {len(logins)}",
        f"IPs diferentes ......... {len(por_ip)}",
        "",
        "Por servico falso:",
    ]
    maior = max(por_servico.values())
    for nome in ("ssh", "http", "telnet"):
        qtd = por_servico.get(nome, 0)
        linhas.append(f"  {nome:<7} {qtd:>4}  {barra(qtd, maior)}")

    linhas += ["", "IPs que mais apareceram:"]
    for ip, qtd in por_ip.most_common(5):
        linhas.append(f"  {ip:<18} {qtd} evento(s)")

    if usuarios:
        linhas += ["", "Usuarios mais tentados:"]
        for usuario, qtd in usuarios.most_common(5):
            linhas.append(f"  {usuario:<18} {qtd} tentativa(s)")

    if comandos:
        linhas += ["", "Comandos / pedidos mais tentados:"]
        for comando, qtd in comandos.most_common(8):
            linhas.append(f"  {qtd:>3}x  {comando}")

    linhas += ["", "Ultimos eventos:"]
    for e in eventos[-8:]:
        extra = e.get("comando") or e.get("usuario") or e.get("detalhe") or ""
        linhas.append(f"  {e['quando']}  {e['servico']:<7} {e['ip']:<15} "
                      f"{e['evento']:<16} {extra}")
    linhas.append("=" * 58)
    return "\n".join(linhas)


# --------------------------------------------------------------------------
# Linha de comando
# --------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Honeypot simples educacional (SSH/HTTP/Telnet falsos).")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_servir = sub.add_parser("servir", help="sobe os servicos falsos")
    p_servir.add_argument("--host", default=HOST_PADRAO,
                          help="endereco pra escutar (padrao: 127.0.0.1, "
                               "so o proprio computador)")
    p_servir.add_argument("--ssh-porta", type=int, default=PORTAS_PADRAO["ssh"])
    p_servir.add_argument("--http-porta", type=int, default=PORTAS_PADRAO["http"])
    p_servir.add_argument("--telnet-porta", type=int,
                          default=PORTAS_PADRAO["telnet"])
    p_servir.add_argument("--log", default=str(LOG_PADRAO))
    p_servir.add_argument("--duracao", type=float, default=0,
                          help="segundos pra rodar e parar sozinho "
                               "(0 = ate apertar Ctrl+C)")

    for nome in ("relatorio", "dashboard"):
        p = sub.add_parser(nome, help="mostra o resumo do log no terminal")
        p.add_argument("--log", default=str(LOG_PADRAO))

    args = parser.parse_args()

    if args.comando in ("relatorio", "dashboard"):
        print(montar_relatorio(ler_eventos(Path(args.log))))
        return 0

    portas = {"ssh": args.ssh_porta, "http": args.http_porta,
              "telnet": args.telnet_porta}
    honeypot = Honeypot(host=args.host, portas=portas, log=args.log).iniciar()
    print("Honeypot no ar (servicos falsos, nada aqui da acesso de verdade):")
    for nome, porta in honeypot.portas.items():
        print(f"  {nome:<7} {args.host}:{porta}")
    print(f"Log: {args.log}")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("AVISO: escutando fora do localhost. So faca isso na sua "
              "rede ou com autorizacao expressa.")
    print("Ctrl+C pra parar." if not args.duracao
          else f"Parando sozinho em {args.duracao:g}s.")
    try:
        if args.duracao:
            time.sleep(args.duracao)
        else:
            while True:
                time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nParando...")
    finally:
        honeypot.parar()
    print(montar_relatorio(ler_eventos(Path(args.log))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
