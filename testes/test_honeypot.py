"""Testes de verdade: sobe o honeypot e conecta nos servicos falsos.

Rodar da pasta do projeto:
    python -m unittest discover -s testes -v
"""

import json
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from honeypot import Honeypot, ler_eventos, mascarar, montar_relatorio


def conversar(porta, falas, ler_antes=True):
    """Conecta, le o que o servico mandar e responde linha por linha."""
    recebido = b""
    with socket.create_connection(("127.0.0.1", porta), timeout=5) as s:
        s.settimeout(2)
        for fala in falas:
            try:
                recebido += s.recv(4096)
            except socket.timeout:
                pass
            s.sendall(fala.encode() + b"\n")
            time.sleep(0.05)
        try:
            while True:
                pedaco = s.recv(4096)
                if not pedaco:
                    break
                recebido += pedaco
        except socket.timeout:
            pass
    return recebido.decode("utf-8", errors="replace")


class TesteHoneypot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.log = Path(cls.tmp.name) / "eventos.jsonl"
        # Porta 0 = o sistema escolhe uma livre pra cada servico.
        cls.hp = Honeypot(portas={"ssh": 0, "http": 0, "telnet": 0},
                          log=cls.log).iniciar()

    @classmethod
    def tearDownClass(cls):
        cls.hp.parar()
        cls.tmp.cleanup()

    def eventos(self):
        time.sleep(0.2)  # da tempo da thread gravar no log
        return ler_eventos(self.log)

    def test_1_mascarar_senha(self):
        self.assertEqual(mascarar(""), "")
        self.assertEqual(mascarar("segredo123"), "*** (10 caracteres)")
        self.assertNotIn("segredo", mascarar("segredo123"))

    def test_2_ssh_falso_registra_login(self):
        resposta = conversar(self.hp.portas["ssh"], ["root", "senhaDoRoot!"])
        self.assertIn("SSH-2.0", resposta)
        self.assertIn("Permission denied", resposta)
        logins = [e for e in self.eventos()
                  if e["servico"] == "ssh" and e["evento"] == "tentativa_login"]
        self.assertTrue(any(e["usuario"] == "root" for e in logins))
        self.assertTrue(all("senhaDoRoot" not in json.dumps(e) for e in logins))

    def test_3_ssh_cliente_de_verdade_e_anotado(self):
        resposta = conversar(self.hp.portas["ssh"], ["SSH-2.0-OpenSSH_9.6"])
        self.assertIn("Permission denied", resposta)
        clientes = [e for e in self.eventos() if e["evento"] == "cliente_ssh"]
        self.assertTrue(any("OpenSSH_9.6" in e["detalhe"] for e in clientes))

    def test_4_telnet_falso_registra_comandos_sem_executar(self):
        resposta = conversar(self.hp.portas["telnet"],
                             ["admin", "123456", "whoami", "ls", "exit"])
        self.assertIn("Bem-vindo", resposta)
        comandos = [e["comando"] for e in self.eventos()
                    if e["servico"] == "telnet" and e["evento"] == "comando"]
        self.assertIn("whoami", comandos)
        self.assertIn("ls", comandos)
        bruto = self.log.read_text(encoding="utf-8")
        self.assertNotIn("123456", bruto)  # senha nunca em texto puro

    def test_5_http_falso_registra_visita_e_login(self):
        porta = self.hp.portas["http"]
        with socket.create_connection(("127.0.0.1", porta), timeout=5) as s:
            s.sendall(b"GET /admin HTTP/1.1\r\nHost: localhost\r\n"
                      b"User-Agent: TesteNavegador/1.0\r\n\r\n")
            pagina = s.recv(8192).decode("utf-8", errors="replace")
        self.assertIn("200 OK", pagina)
        self.assertIn("Painel de Administracao", pagina)

        corpo = "usuario=admin&senha=admin123"
        with socket.create_connection(("127.0.0.1", porta), timeout=5) as s:
            s.sendall((f"POST /login HTTP/1.1\r\nHost: localhost\r\n"
                       f"Content-Type: application/x-www-form-urlencoded\r\n"
                       f"Content-Length: {len(corpo)}\r\n\r\n{corpo}").encode())
            resposta = s.recv(8192).decode("utf-8", errors="replace")
        self.assertIn("401", resposta)

        eventos = self.eventos()
        self.assertTrue(any(e["servico"] == "http" and e["evento"] == "visita"
                            and e["comando"] == "GET /admin" for e in eventos))
        self.assertTrue(any(e["servico"] == "http"
                            and e["evento"] == "tentativa_login"
                            and e["usuario"] == "admin" for e in eventos))
        self.assertNotIn("admin123", self.log.read_text(encoding="utf-8"))

    def test_6_relatorio_resume_o_log(self):
        relatorio = montar_relatorio(self.eventos())
        self.assertIn("HONEYPOT - RELATORIO", relatorio)
        self.assertIn("Tentativas de login", relatorio)
        self.assertIn("127.0.0.1", relatorio)
        self.assertIn("root", relatorio)


if __name__ == "__main__":
    unittest.main()
