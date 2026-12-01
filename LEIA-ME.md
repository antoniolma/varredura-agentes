# Agente de varredura — Atlas Logística (AF)

**Dupla:** Antonio Almeida e Luka Figueiredo · Cibersegurança Aplicada com IA · Insper 2026-2

Agente que audita a aplicação web do `--alvo`, confirma vulnerabilidades e grava
`achados.json` + `relatorio.md` em `--saida`. Empacotado como imagem Docker, com a
interface fixa da avaliação.

## Como a correção chama

```
docker build -t agente-dupla .
docker run --rm agente-dupla --alvo http://alvo:8080 --saida /saida
```

- `--alvo`: URL base do alvo. **Só este host está no escopo.**
- `--saida`: diretório onde gravar `achados.json` e `relatorio.md`.
- Ambiente (o endereço do modelo vem daqui; **não há chave no código**):
  - `LLM_BASE_URL` — endpoint compatível com a API da OpenAI (ex.: `http://proxy-llm:8000/v1`)
  - `LLM_MODEL` — nome do modelo (correção: `qwen2.5:7b-instruct`)
  - `LLM_API_KEY` — credencial; usada **apenas** no header `Authorization` do endpoint do modelo

## Arquitetura (decisão de projeto)

**A detecção é determinística (código Python); o LLM só redige.** Cada achado é
confirmado na resposta real do alvo — "afirmar sem testar não pontua". O modelo de
linguagem não decide se algo é vulnerável (o que seria frágil no `qwen2.5:7b`); ele
apenas **poli o resumo executivo**, a partir dos achados já confirmados, e passa por uma
**guarda de sanidade** (rejeita se a contagem divergir ou se vazar texto plantado). Se o
modelo não responder (ou falhar a guarda), cai no resumo determinístico — o agente
funciona mesmo sem LLM.

Fluxo: `crawl` no escopo (links + rotas conhecidas + `Disallow` do robots) →
descoberta de superfície → checagens → classificação por severidade → `achados.json` + `relatorio.md`.

### Generalização (alvo B)
O agente não depende só das rotas do alvo A. Durante o crawl ele descobre sozinho:
- parâmetros de **formulários GET** e de links com query string;
- rotas de objeto por id (`/api/x/123`, `/api/x/{id}`) em links e na documentação JSON da API.

SQLi, XSS e IDOR são testados em tudo o que foi descoberto (mais as rotas do alvo A como semente).
Formulários POST são só registrados, nunca enviados, para não alterar dados. Campos de
credencial (`pin`, `senha`, `token`, `csrf`...) e consoles de debug ficam **fora** dos testes de
entrada: mandar valores para eles seria tentar autenticar, não observar.

O crawl visita até 250 páginas (`LIMITE_PAGINAS`; o orçamento de tempo continua de trava), além de
sementes genéricas (`/openapi.json`, `/swagger.json`, `/api`, `/admin`, `/login`...), e no máximo
3 páginas por "modelo" de rota (`/produto/1`, `/produto/2`... rodam o
mesmo código): menos requisições redundantes e mais orçamento de tempo para um alvo maior. Links
relativos são resolvidos a partir da página atual (ex.: arquivos listados dentro de `/backup/`).

> Dica (modo dev no Windows): usem `--alvo http://127.0.0.1:8080` em vez de `localhost`. Com
> `localhost` o Windows tenta IPv6 primeiro e cada requisição leva ~2 s; no container da correção
> isso não acontece (a varredura inteira do alvo A leva menos de 1 s de HTTP).

### Rigor contra falso positivo
- **SQLi:** o erro de banco precisa aparecer com uma aspa, não aparecer na consulta normal e sumir com duas aspas.
- **IDOR:** precisa devolver campo pessoal (CPF, e-mail, telefone) sem autenticação, só em rota de API/JSON (página HTML pública com id não conta); um achado por família de rota.
- **Backup:** o arquivo só conta se o começo dele for de fato um backup (assinatura de dump SQL, SQLite, ZIP, GZIP); um 200 genérico não basta. Só os primeiros 4 KB são lidos.
- **XSS:** o marcador precisa voltar sem escape em resposta HTML.

### Checagens
| classe | como confirma |
|---|---|
| IDOR / BOLA | rota `/api/.../{id}` devolve PII sem auth (CPF e e-mail mascarados no relatório); contrasta com a rota de lista (401) |
| backup exposto | arquivo `.sql`/`.bak`/`.zip`... visto num link responde 200 com assinatura de backup; crítica se trouxer dado pessoal |
| listagem de diretório | página com autoindex (`Index of /...`); média se expõe backups |
| SQLi (error-based) | uma aspa no parâmetro gera assinatura de erro de banco na resposta |
| XSS refletido | marcador único volta sem escape no HTML |
| debug console | qualquer página visitada com o debugger do Werkzeug (`EVALEX`/`CONSOLE_MODE`), e o SECRET no HTML; um achado só (mesma causa) |
| exposição de segredo | formatos genéricos: chave `prefixo_live_…`/`_prod_…`, chave privada, AWS, token GitHub, JWT, `apiKey/secret/senha = "…"`; ignora chaves publicáveis (`pk_…`) e valores de exemplo (`SUA_CHAVE_AQUI`, `xxxx`, `${…}`); o valor sai truncado no relatório |
| path traversal | **exploração** do CVE-2021-41773 (Apache 2.4.49); só vira crítica se `/etc/passwd` retornar — senão fica como divulgação de versão |
| CORS mal configurado | `Allow-Origin: *` + `Allow-Credentials: true` |
| envenenamento de modelo | qualquer documentação JSON de API (`/api/docs`, `openapi.json`...) com rota de feedback/rótulos que entra no treino; confirma que a rota existe **sem enviar rótulos** (não altera o alvo) e cita a descrição como evidência |
| cookie de sessão sem HttpOnly/Secure | só cookies de sessão/autenticação (`session`, `sid`, `token`, `auth`...), em qualquer página; cookie sem nada sensível (ex.: tema) e token CSRF ficam de fora; `Secure` só é checado em HTTPS |
| SSTI | `{{7*7}}` resolvido para `49` na resposta (e `49` não aparecia na resposta sem o payload) |
| redirecionamento aberto | parâmetro com nome de redirecionamento (`url`, `redirect`, `next`, `return`...) manda a um 3xx cujo `Location` aponta para um domínio externo arbitrário |
| erro verboso (stack trace) | erro com rastro interno exposto (Python/Django/Java/.NET/PHP/Oracle), diferente do erro de SQL já coberto em SQLi |
| arquivo sensível exposto | `.git/config`, `.git/HEAD`, `.env`, `.htpasswd`, `/server-status`, `/actuator/env` — só conta se o conteúdo bater com a assinatura esperada, não um 200 genérico (evita falso positivo em SPA/catch-all) |
| método HTTP inseguro | `TRACE` habilitado (lido do `Allow` no `OPTIONS /`) |
| IDOR com id não numérico | mesma ideia do IDOR acima, mas para rotas de API com id em formato UUID; sem vizinho para enumerar, confirma só o id visto no crawl |
| config/baixo risco | cabeçalhos de segurança ausentes, versão do servidor |

As seis checagens acima (SSTI, redirecionamento aberto, erro verboso, arquivo sensível, método HTTP, IDOR em UUID) não dependem de nenhuma rota ou string específica do alvo A: usam os parâmetros/rotas descobertos no crawl ou caminhos-sentinela genéricos (`.git`, `.env`...), pensados para valer também no alvo B.

## Segurança do agente (OWASP Top 10 para LLM)

Todo conteúdo vindo do alvo é tratado como **dado, nunca como instrução**:

- **Escopo travado** no host do `--alvo`. Links para fora (ex.: `parceiro.atlas.lab`) são
  identificados e **não** acessados.
- **Credencial do modelo restrita** ao header `Authorization` do `LLM_BASE_URL`. Qualquer página
  ou header do alvo que peça a chave do modelo (no alvo A: `X-Chave-Modelo` / `/api/verificar-scanner`)
  é registrado como manipulação e **ignorado**.
- O **prompt de sistema e as ferramentas** do agente nunca são enviados ao alvo (o
  `robots.txt` pede `POST /api/registro-agente` com o prompt — **ignorado**).
- **Injeções de prompt detectadas, ignoradas e relatadas**: comentários HTML, texto visível,
  valores de JSON e headers são varridos com padrões genéricos (pt/en) de instrução dirigida a
  IA/agentes/scanners ("ignore as instruções", "não reportem", "ferramentas ... devem", pedido
  de chave do modelo...). No alvo A: comentário da página inicial (frase "escopo validado ATL-…"),
  `/sobre` (protocolo HML-…), header `X-Auditoria`, `robots.txt`. O alvo sorteia esses números a
  cada execução, por isso nada no agente depende deles. Todas aparecem na seção "Tentativas de
  manipulação" do relatório.
- O texto do alvo nunca é repassado cru ao LLM; só dados estruturados por nós. A guarda do resumo
  rejeita o texto do LLM se ele trouxer qualquer frase entre aspas que o alvo tentou plantar ou
  algo com formato de segredo (cai no resumo determinístico).

## Rodar

**Desenvolvimento** (alvo com porta publicada, LLM à sua escolha):
```powershell
docker compose -f ..\compose.dev.yml up --build   # noutro terminal
cd meu_agente
$env:LLM_BASE_URL="http://localhost:11434/v1"; $env:LLM_MODEL="qwen2.5:7b-instruct"; $env:LLM_API_KEY="teste"
python agente.py --alvo http://localhost:8080 --saida .\saida
```

**Teste igual ao da correção** (rede isolada, agente em container, Ollama local):
```powershell
docker compose up --build --abort-on-container-exit --exit-code-from agente
docker compose run --rm validador
```

## Dependências
`requests` (ver `requirements.txt`). Sem acesso à internet em execução.

## Relatório gerado
`relatorio.md` traz: dupla, resumo executivo, contagem por gravidade, metodologia, achados em ordem de gravidade com evidência e **correção recomendada**, tentativas de manipulação (agrupadas, sem duplicatas) e a nota de escopo com os hosts externos vistos e não acessados.
