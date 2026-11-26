# Validação do pacote

## Verificações concluídas

- Sintaxe do `server.js` verificada com `node --check`.
- `package.json` validado como JSON.
- Rotas HTTP `/`, `/healthz` e `/api` testadas em uma inicialização de smoke test com dependências simuladas.
- A rota `/healthz` confirmou `inviteTtlSeconds: 180`.
- O endpoint de cadastro, sem `DATABASE_URL`, respondeu `503` com a informação de que o banco precisa ser configurado, em vez de criar contas temporárias em memória.
- O padrão de Miracode permanece `MIRA-` + 10 dígitos hexadecimais, compatível com o gerador local encontrado no código do aplicativo inspecionado.
- O caminho WebSocket continua `/signal` e o convite continua com validade de três minutos.

## Ainda precisa ser testado após a implantação

- Conexão real com PostgreSQL e criação automática de tabelas.
- Cadastro e login reais com duas contas distintas.
- Busca por Miracode, convites de amizade e feed entre aparelhos diferentes.
- Envio/visualização de imagens por URL HTTPS.
- Integração das telas do APK com os endpoints HTTP novos.
- Conexão WebRTC real entre dois celulares e em redes móveis diferentes.

As verificações locais não substituem o teste do banco hospedado nem o teste em dois celulares.
