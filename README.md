# Monitor de pastas temporarias

Script em Python para:

- monitorar pastas temporarias e caches comuns
- destacar pastas pesadas do usuario e do sistema
- explicar para que cada pasta serve e o nivel de risco para limpeza
- limpar pastas quando voce solicitar

## Requisitos

- Python 3.9+
- Windows (foi pensado para caminhos de ambiente do Windows)

## Instalação

1. Certifique-se de ter o [Python 3.9+](https://www.python.org/downloads/) instalado no seu computador.
2. Faça o download do arquivo `monitor_pastas.py` deste repositório ou clone o repositório usando `git clone https://github.com/somosbantu-create/limpador.git`.
3. Abra o terminal (Prompt de Comando ou PowerShell) na pasta onde o arquivo foi salvo.

## Uso rapido

Rodar varredura completa:

```bash
python monitor_pastas.py scan
```

Varredura profunda com camada inteligente de novos locais limpaveis:

```bash
python monitor_pastas.py scan --smart --smart-min-mb 100 --root-depth 5 --top 10
```

Rodar varredura sem snapshot (sem comparacao com leitura anterior):

```bash
python monitor_pastas.py scan --no-snapshot
```

Adicionar pasta extra na varredura:

```bash
python monitor_pastas.py scan --extra "%USERPROFILE%\\Videos"
```

Listar alvos pre-configurados:

```bash
python monitor_pastas.py targets
```

Simular limpeza (nao apaga nada):

```bash
python monitor_pastas.py clean temp-user windows-temp --dry-run
```

Executar limpeza real (com confirmacao):

```bash
python monitor_pastas.py clean temp-user windows-temp
```

Executar limpeza real sem confirmacao:

```bash
python monitor_pastas.py clean temp-user windows-temp --yes
```

## Niveis de limpeza

- `safe`: em geral pode limpar
- `caution`: limpar com revisao e cuidado
- `avoid`: evitar limpeza direta (so com `--force`)

## Observacoes

- O script limpa o **conteudo** da pasta alvo, nao remove a pasta raiz.
- Alguns arquivos podem falhar por estarem em uso no momento da limpeza.
- O arquivo `.monitor_snapshot.json` guarda o ultimo tamanho medido para mostrar delta.
