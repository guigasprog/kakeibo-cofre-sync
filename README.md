# Kakeibo Cofre — sincronização com servidor cego

Site de orçamento (estilo Kakeibo) com criptografia de ponta a ponta no navegador e um servidor
próprio que **só guarda texto cifrado**. Sem dependências: Node 18+.

## Subir o servidor

```bash
cd kakeibo-cofre-sync
INVITE_CODE="troque-este-codigo" node server.js     # http://127.0.0.1:8787
```

Variáveis de ambiente:

| Variável | Padrão | Função |
|---|---|---|
| `PORT` / `HOST` | `8787` / `127.0.0.1` | Endereço de escuta |
| `DATA_DIR` | `./data` | Onde ficam os cofres (um `.json` cifrado por cofre) |
| `INVITE_CODE` | vazio | Se definido, exigido para cadastrar um cofre novo. **Defina em produção.** |
| `TRUST_PROXY` | `0` | `1` para ler o IP real em `X-Forwarded-For` (atrás de proxy) |
| `ALLOWED_ORIGIN` | vazio | CORS, só se o site for servido de outro domínio |

Docker: `docker build -t kakeibo-cofre . && docker run -d -p 8787:8787 -v kakeibo-data:/data -e INVITE_CODE=... kakeibo-cofre`

### HTTPS é obrigatório fora de `localhost`
O navegador só libera a Web Crypto em contexto seguro. Exemplo com Caddy (certificado automático):

```
cofre.suaempresa.com.br {
    reverse_proxy 127.0.0.1:8787
}
```
(com `TRUST_PROXY=1` no servidor).

## Usar

1. Abra o endereço do servidor, crie a **senha mestra** (sem recuperação).
2. Escudo → **Sincronização** → conecte (o endereço já vem preenchido; informe o código de convite).
3. **Segundo aparelho:** no primeiro, escudo → *Backup e restauração* → copiar. No segundo, na tela inicial
   toque em *Já tenho um backup*, cole, destranque com a mesma senha e conecte ao mesmo servidor.
   Os dados vêm do servidor; o backup só leva o cofre (chaves trancadas).

## Usar no celular (atalho na tela inicial) e offline

É um **site**: não há loja de aplicativos nem instalação. Basta abrir o endereço no navegador.
Quem quiser um ícone na tela do celular faz pelo próprio navegador:

- **iPhone/Safari:** Compartilhar → **Adicionar à Tela de Início**.
- **Android/Chrome:** menu (⋮) → **Adicionar à tela inicial**.

O site não insiste nem mostra convite de instalação; a dica fica discreta no escudo (configurações).
Aberto pelo atalho, ele ocupa a tela inteira, com o ícone e as cores do site.

- **Offline:** depois de aberto uma vez, o site funciona sem internet (o service worker guarda só as páginas e ícones; os dados já ficam cifrados no aparelho). A sincronização retoma quando a rede volta.
- **Atualizações:** com rede, abre sempre a versão mais nova do servidor.
- **Atalhos:** segurar o ícone no Android oferece *Nova despesa* e *Nova receita*.
- **Armazenamento protegido:** o site pede ao navegador para não apagar os dados quando faltar espaço; o estado aparece nas configurações. Faça backup mesmo assim.
- O service worker nunca intercepta `/api/` nem guarda dados do usuário.

## Rotação de chaves (se suspeitar de vazamento)

Escudo → **Rotacionar chaves**. Gera novos pares RSA-3072 e ECDSA, recifra **todos** os registros e, se quiser, define uma nova senha.

1. Confirma a senha atual e testa que o cofre novo abre (amostra de registros) **antes** de trocar.
2. Troca tudo localmente numa única transação do navegador: ou vale o cofre novo inteiro, ou continua o antigo.
3. Com sincronização ativa: cadastra o cofre novo no servidor (precisa do código de convite), envia todos os dados e **só então apaga o cofre antigo** de lá.
4. Abre o novo backup para você copiar.

Depois da rotação:
- Chaves e senha antigas **não abrem nenhum registro novo** (verificado em teste).
- Aparelhos antigos continuam abrindo os dados locais que já tinham, mas **não sincronizam mais** ("cofre desconhecido"). Para voltar a usá-los: *Já tenho um backup* com o backup **novo** e conectar de novo.
- **Destrua os backups antigos** (arquivos `.json.gz` do servidor e textos copiados): quem tiver um backup antigo e a senha antiga ainda lê os dados daquele momento. A rotação protege o futuro, não apaga o passado.
- Se o servidor estiver fora do ar na hora, a rotação vale neste aparelho e o site avisa; basta reconectar em *Sincronização*.

## Importar extratos (OFX e CSV)

Aba **Atividade → Importar extrato**. Escolha a conta de destino e o arquivo do banco; tudo é lido e processado **no aparelho** (nada é enviado).

- **OFX/QFX:** formato mais confiável. Usa o `FITID` do banco para não duplicar. Funciona com arquivos em UTF-8 ou Windows-1252 (acentos preservados).
- **CSV:** detecta separador (`;`, `,` ou tab), a linha de cabeçalho (mesmo com texto do banco antes) e as colunas de data, descrição e valor ou débito/crédito. Se errar, corrija nos seletores de coluna; a prévia atualiza na hora.
- **Fatura de cartão:** marque *Inverter sinal* quando o valor positivo significar gasto.
- **Grupo sugerido:** aprende com os lançamentos que você já categorizou (descrições iguais ou com palavras em comum) e, na falta deles, usa um dicionário de nomes comuns (supermercado, Uber, Netflix etc.) apontando para os grupos que você tem. Confira e ajuste antes de importar; o que o site não reconhece fica *Sem grupo*.
- **Duplicados:** linhas que já existem na conta (mesmo `FITID`, ou mesma data, tipo e valor) aparecem desmarcadas e sinalizadas. Você pode marcá-las se forem compras realmente repetidas.
- **Transferências entre contas:** se uma linha do extrato tem um par oposto já lançado em **outra conta** (mesmo valor, entrada × saída, até 3 dias de diferença), o site mostra *Parece transferência com a conta X* e oferece **unir**. Unir troca o par por **um único lançamento de transferência** (a lápide do lançamento antigo sincroniza normalmente). Pares do mesmo dia ou com 1 dia de diferença vêm marcados; de 2 a 3 dias, desmarcados. Sem isso, mover 800 reais para a poupança apareceria como despesa numa conta e receita na outra e distorceria orçamento e estatísticas. Se o destino for poupança ou investimento, o grupo de poupança é aplicado automaticamente. Importe o extrato de uma conta e depois o da outra: o segundo reconhece o primeiro.
- **Reimportação segura:** uma transferência já unida é reconhecida como duplicada nas duas contas.
- Importa até 1000 linhas por vez; o lote é cifrado e marcado para sincronizar de uma só vez.
- Datas são lidas como dia/mês/ano. Valores com ponto como milhar só são reconhecidos assim quando o CSV usa `;` (padrão dos bancos brasileiros).

## Relatório mensal (PDF)

Aba **Orçamento → Relatório do mês (PDF)**. Navegue entre os meses com ‹ › e use **Imprimir / salvar PDF** (no diálogo do navegador, escolha *Salvar como PDF*).

Conteúdo: receitas, despesas, poupança e quanto ficou sem destino (com a comparação com o mês anterior); previsto × realizado por grupo com situação (dentro, acima, meta atingida); as 8 maiores despesas; patrimônio no início e no fim do mês; progresso das metas; e uma folha de **reflexão do mês** com as quatro perguntas do Kakeibo para escrever à mão.

- Gerado **no aparelho**, sem servidor nem biblioteca externa. O PDF tem texto selecionável, sai em A4 e fica sempre em papel branco, mesmo com o site em tema escuro.
- Na impressão só o relatório aparece (nada do resto do site).
- Trancar o cofre (ou a trava automática) **apaga o relatório da tela**.
- **O PDF não é cifrado.** Depois de salvo, a proteção é responsabilidade sua: guarde-o com cuidado.
- Meses em andamento mostram os dados até hoje e avisam disso.

## Saldo acumulado entre meses e visão anual

**Acumular saldo (envelope):** em *Orçamento*, toque num grupo de gasto → *Acumular o saldo para o mês seguinte* e escolha a partir de qual mês.
O que sobrar (ou faltar) vira parte do valor disponível do mês seguinte. Serve para gastos irregulares, como manutenção do carro ou presentes.

- Na lista aparece *Sobrou R$ X* ou *Estourou R$ X dos meses anteriores*, e o valor disponível (previsto + acumulado). Se o disponível ficar negativo, o site diz *saldo negativo de R$ X* e a barra fica vermelha.
- Meses até o mês inicial não têm acúmulo; cada mês seguinte soma as diferenças de todos os anteriores desde então.
- O acúmulo usa o valor previsto **atual** do grupo para todos os meses (o site não guarda histórico de mudanças do previsto). Se você mudar o previsto, os acúmulos passados são recalculados.
- Grupos de poupança não acumulam. O relatório mensal mostra *inclui ± R$ X acumulado* nos grupos que acumulam.

**Visão do ano** (Orçamento → *Visão do ano*, ou *Ver ano* dentro do relatório): receitas, despesas e poupança mês a mês, gastos por grupo no ano (previsto, realizado, sobra, média, barras mês a mês e saldo acumulado) e a variação do patrimônio. Sai em PDF **A4 paisagem**.
- Previsto e médias contam só os meses **a partir do primeiro com lançamentos** no ano (se você começou em setembro, o previsto é de 3 meses, não de 11). Meses sem dados aparecem como "—".

## Modelo de segurança

- **Cifra:** cada registro tem chave AES-256-GCM própria, protegida por **RSA-OAEP 3072**.
- **Integridade:** cada registro (e cada exclusão) é assinado com **ECDSA P-256**; o carimbo de tempo entra na assinatura.
- **Chaves privadas:** ficam trancadas pela senha (PBKDF2-SHA256, 600 mil iterações + AES-256-GCM) e **nunca vão ao servidor**.
- **Login no servidor:** desafio assinado com ECDSA (nonce de uso único, 60 s). Não existe senha de servidor. O identificador do cofre é o SHA-256 da chave pública.
- **Servidor:** verifica a assinatura de toda escrita, limita tamanho, taxa e tentativas, e serve o site com CSP por hash (sem `unsafe-inline` em scripts).
- **Conflitos:** última escrita vence (por carimbo de tempo do aparelho). Relógios muito desajustados podem fazer uma edição antiga prevalecer.

### O que o servidor (ou quem o invadir) consegue
Ver tamanho, quantidade e horários dos registros; apagar ou omitir dados; reenviar versões antigas **que ele já tenha**.
Não consegue ler valores, criar ou alterar registros válidos, nem se passar pelo cofre.
Faça backup periódico (escudo → Backup) — o servidor não é backup.

### Limites conhecidos
- Perdeu a senha mestra: não há como recuperar.
- Quem tiver o aparelho destrancado vê os dados (há trava automática por inatividade).
- O atraso após senhas erradas é do lado do cliente; a proteção real da chave privada é a força da senha.

## Backup do servidor

O servidor só tem texto cifrado, então o backup também é seguro de guardar, mas **sem backup você perde tudo se o disco falhar**.
A ferramenta `tools/backup.js` não precisa parar o servidor para copiar.

```bash
node tools/backup.js snapshot     # cria backups/kakeibo-AAAAMMDD-HHMMSS.json.gz (+ .sha256) e aplica a retenção
node tools/backup.js verify       # confere os dados vivos: identificador, chave e TODAS as assinaturas
node tools/backup.js verify --file backups/kakeibo-….json.gz
node tools/backup.js list
node tools/backup.js restore --to /var/lib/kakeibo      # usa o backup mais recente (ou --file ARQUIVO)
```

- `snapshot` **verifica antes de copiar** e aborta (código 2) se algum cofre estiver corrompido, para não substituir um bom backup por um ruim.
- `restore` confere o `.sha256` e as assinaturas, recusa sobrescrever sem `--force` e só deve ser usado com o servidor **parado**.
- Retenção padrão: 7 dias, 4 semanas e 6 meses (`--keep-daily`, `--keep-weekly`, `--keep-monthly`; `prune --dry-run` simula).
- Variáveis: `DATA_DIR` (dados) e `BACKUP_DIR` (destino, padrão `./backups`).

### Agendar (systemd)

`/etc/systemd/system/kakeibo-backup.service`
```ini
[Service]
Type=oneshot
User=kakeibo
Environment=DATA_DIR=/var/lib/kakeibo BACKUP_DIR=/var/backups/kakeibo
WorkingDirectory=/opt/kakeibo-cofre-sync
ExecStart=/usr/bin/node tools/backup.js snapshot
```
(o `snapshot` já verifica a integridade antes de copiar; se falhar, o serviço termina com erro e o systemd registra a falha.)

`/etc/systemd/system/kakeibo-backup.timer`
```ini
[Timer]
OnCalendar=*-*-* 03:30:00
Persistent=true
[Install]
WantedBy=timers.target
```
`systemctl enable --now kakeibo-backup.timer`

Alternativa com cron: `30 3 * * * cd /opt/kakeibo-cofre-sync && DATA_DIR=/var/lib/kakeibo BACKUP_DIR=/var/backups/kakeibo node tools/backup.js snapshot >> /var/log/kakeibo-backup.log 2>&1`

### Copie para fora da máquina
Backup no mesmo disco não protege contra falha do disco ou do servidor. Envie a pasta de backups para outro local
(por exemplo `rclone sync /var/backups/kakeibo remoto:kakeibo-backups`). Os arquivos já estão cifrados pelos clientes.
**Teste a restauração de vez em quando** em outra pasta: `restore --to /tmp/teste` seguido de `verify`.

## Testes
`npm test` roda 52 verificações (mais testes de ponta a ponta no navegador, não incluídos no pacote): protocolo do servidor (login, replay, assinaturas forjadas, adulteração, conflito, exclusão, CSP, arquivos PWA), ferramenta de backup e leitores de extrato (datas, números, CSV, OFX, codificação).
