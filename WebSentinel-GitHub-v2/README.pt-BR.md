# WebSentinel

**See Beyond the Surface.**

**Desenvolvedor:** [VoidKernelX](https://github.com/VoidKernelX)  
**Versão:** WebSentinel CLI v2.0.0

WebSentinel é uma ferramenta open-source de diagnóstico e análise de sites, com foco em segurança, desempenho, SEO, privacidade e acessibilidade.

> Use o WebSentinel apenas em sites que você possui ou tem permissão explícita para testar.

## O que é o WebSentinel?

O WebSentinel é uma CLI em Python para diagnósticos web passivos e não destrutivos. Ele executa verificações autorizadas, coleta sinais observáveis, calcula pontuações por categoria e gera relatórios em JSON, HTML e CSV.

## Principais funcionalidades

- **15 módulos de análise**: scan, intelligence, headers, SSL/TLS, DNS, tech, performance, SEO, cookies, privacy, accessibility, links, sitemap, robots e API inspector.
- **Sistema de pontuação**: Segurança, Desempenho, SEO, Privacidade, Acessibilidade e Nota Geral (0-100).
- **Relatórios**: geração e exportação em JSON, HTML e CSV.
- **Gerenciamento**: histórico, comparação de relatórios, batch scan, watchlist, gerenciador de plugins, configurações e central de exportação.
- **Controles de segurança**: validação de URL, bloqueio SSRF/destinos privados/metadata, revalidação de redirecionamentos, timeouts, limites de requisições, limite de tamanho de resposta e limites de concorrência.

## Tecnologias utilizadas

- Python 3.11+
- Rich (interface de terminal)
- Requests (cliente HTTP)
- BeautifulSoup4 (parser HTML)
- dnspython (consultas DNS)
- Pytest (testes automatizados)

## Requisitos

- Python 3.11 ou superior
- Windows, Linux ou macOS
- Acesso à internet apenas para alvos autorizados

## Instalação

### Windows (recomendado)

1. Extraia o ZIP.
2. Execute `INSTALL.bat`.
3. Execute `START.bat`.

### Instalação manual

```bash
python -m venv .venv
# Windows
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt
# Linux/macOS
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
```

## Como executar

```bat
START.bat
```

Ou diretamente:

```bash
.venv\Scripts\python.exe main.py
.venv\Scripts\python.exe main.py scan https://example.com
.venv\Scripts\python.exe main.py full https://example.com --json --html --csv
```

## Exemplos de comandos

```bash
websentinel scan https://example.com
websentinel ssl https://example.com
websentinel dns example.com
websentinel full https://example.com
websentinel history
websentinel batch targets.txt
websentinel compare report-a.json report-b.json
websentinel watch --list
websentinel plugins --list
websentinel export report.json --format html
```

Executando pelo código-fonte:

```bash
python main.py <comando> [opções]
```

## Sistema de pontuação

O WebSentinel gera pontuações de 0 a 100:

| Categoria | Foco |
|---|---|
| Security | Headers, TLS, sinais de exposição e verificações de segurança |
| Performance | Tempo de resposta e observações de desempenho |
| SEO | Metadados, sinais de indexação e boas práticas básicas |
| Privacy | Cookies, trackers e sinais de privacidade/terceiros |
| Accessibility | Verificações básicas de acessibilidade |
| Overall | Visão agregada das categorias |

As pontuações são indicadores de diagnóstico, não prova de segurança ou conformidade.

## Relatórios

O WebSentinel pode gerar:

- **JSON**: relatório estruturado para uso por ferramentas.
- **HTML**: relatório legível para análise e compartilhamento.
- **CSV**: exportação tabular para planilhas e acompanhamento.

## Segurança e limitações

- O WebSentinel foi projetado para diagnósticos **autorizados, passivos e não destrutivos**.
- Ele **não** realiza exploração, força bruta, negação de serviço, bypass de autenticação ou evasão.
- Proteções SSRF bloqueiam destinos privados/locais/metadata e revalidam redirecionamentos.
- Os resultados dependem do que o alvo expõe publicamente e podem conter falsos positivos ou achados incompletos.
- Uma boa pontuação não garante que o site esteja seguro, em conformidade ou livre de vulnerabilidades.

## Como contribuir

Contribuições são bem-vindas. Leia [CONTRIBUTING.md](CONTRIBUTING.md) antes de abrir um pull request. Mantenha mudanças passivas, seguras, testadas e documentadas.

## Licença

Este projeto é licenciado sob a licença MIT. Veja [LICENSE](LICENSE).
