# Implantação no Render pelo celular

1. Crie um banco PostgreSQL persistente no Render e copie a URL de conexão.
2. No serviço Node.js atual, abra **Environment** e adicione `DATABASE_URL` com essa URL.
3. Adicione `AUTH_SECRET` com um segredo aleatório longo (32 caracteres ou mais). Não coloque esse valor no GitHub.
4. Se o banco exigir SSL, adicione `PGSSL=require`.
5. Envie os arquivos deste pacote para o repositório usado pelo serviço, substituindo os arquivos antigos do servidor.
6. Faça o deploy. O comando permanece `npm start`.
7. Abra `https://SEU-DOMINIO/healthz` e confira `database: connected` e `inviteTtlSeconds: 180`.
8. O endereço WebSocket do app continua `wss://SEU-DOMINIO/signal`.

**Importante:** o banco guarda contas e publicações; o WebSocket continua usando convites temporários de três minutos. Não remova `DATABASE_URL` nem altere `AUTH_SECRET` depois de começar a usar contas reais.
