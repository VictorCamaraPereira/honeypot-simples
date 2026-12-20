# Honeypot Simples

Uma armadilha educacional: três serviços falsos (SSH, HTTP e Telnet) que
fingem ser de verdade, mas não dão acesso a nada. Eles só anotam quem
tentou entrar, com qual usuário e quais comandos tentou rodar.

É o mesmo conceito que empresas de segurança usam pra estudar como um
ataque acontece, só que numa versão pequena, pra aprender como funciona.

## Aviso importante

Use **só no seu computador ou na sua rede**, ou numa rede onde você tem
autorização expressa do dono. Não exponha isso na internet e não use pra
atrair ou registrar acesso de outras pessoas sem autorização. Por padrão o
programa escuta só em `127.0.0.1` (o próprio computador), justamente pra
ninguém de fora conseguir conectar.

## Como rodar

Só precisa de Python 3.10 ou mais novo. Não instala nada.

```powershell
python honeypot.py servir
```

Isso sobe os três serviços falsos:

| Serviço falso | Endereço        | O que ele finge ser                  |
|---------------|-----------------|--------------------------------------|
| SSH           | `127.0.0.1:2222` | Servidor SSH pedindo login           |
| HTTP          | `127.0.0.1:8080` | Painel de administração com login    |
| Telnet        | `127.0.0.1:2323` | Terminal pedindo login e comandos    |

Pra testar na mão, com o honeypot rodando em outro terminal:

- Abra `http://127.0.0.1:8080` no navegador e tente logar com qualquer coisa.
- Rode `telnet 127.0.0.1 2323`, entre com qualquer usuário/senha e tente
  comandos como `whoami`, `ls`, `cat notas.txt`. As respostas são inventadas,
  nenhum comando roda de verdade.
- Rode `ssh -p 2222 root@127.0.0.1` e veja a tentativa ser registrada.

`Ctrl+C` para o honeypot e já mostra o relatório.

## Relatório

```powershell
python honeypot.py relatorio
```

Mostra no terminal: total de eventos, tentativas de login, IPs diferentes,
quanto cada serviço falso foi procurado, usuários mais tentados, comandos
mais tentados e os últimos eventos. `dashboard` faz a mesma coisa.

## O que fica registrado

Cada evento vira uma linha em `logs/eventos.jsonl`, com data/hora, serviço,
IP de origem, tipo de evento, usuário tentado, comando tentado e a senha
**mascarada** (só o tamanho, tipo `*** (8 caracteres)`). A senha de verdade
nunca é gravada em texto puro — registrar senha dos outros em claro seria
criar um problema novo em vez de estudar um.

## Testes

```powershell
python -m unittest discover -s testes -v
```

Os testes sobem o honeypot de verdade em portas livres, conectam nos três
serviços falsos, tentam login, mandam comandos e conferem se tudo foi
registrado no log com a senha mascarada.

## Limitações (de propósito)

- É um honeypot de **baixa interação**: ele finge a conversa inicial, mas não
  é um sistema de verdade. O SSH falso, por exemplo, manda o banner igual ao
  real e registra quem conectou, mas não faz a criptografia do protocolo.
- Não executa nenhum comando, não abre arquivo nenhum e não dá acesso a nada.
- Feito pra estudo local. Pra uso real em rede, o caminho é uma ferramenta
  madura (Cowrie, T-Pot) numa máquina isolada, com autorização e monitoramento.

## Ideias pra evoluir

1. Gráfico no relatório (eventos por hora, por serviço).
2. Alerta quando o mesmo IP tenta muitas vezes seguidas.
3. Mais serviços falsos (FTP, banco de dados) e respostas mais convincentes.
4. Tela web simples pra ver o relatório no navegador.

## Front de demonstração

Abra `front/index.html` no navegador pra ver a cara do projeto e testar a simulação.
