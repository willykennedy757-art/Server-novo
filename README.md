# Mirafriends Server 2.9.1 — API social + P2P

Servidor Node.js para o Mirafriends. Mantém a sinalização WebRTC existente em `/signal`, com convites de uso único que expiram em **3 minutos**, e adiciona uma API social persistente.

## O que passa a existir no servidor

- Criação de contas com nome, senha e confirmação de senha.
- Miracode único no formato `MIRA-XXXXXXXXXX`.
- Login usando Miracode + senha.
- Pesquisa exata de usuários pelo Miracode.
- Perfil público, edição de nome, @usuário, descrição, Miraculous e URL de avatar.
- Feed de publicações de texto e/ou imagem por URL HTTPS.
- Curtidas, comentários, edição e exclusão das próprias publicações.
- Solicitações de amizade, aceitação, rejeição, lista de amigos e remoção.
- Bloqueio e denúncia de contas/publicações.
- Limites de requisições, senha armazenada com scrypt e sessão assinada com HMAC.

## O que continua P2P

Mensagens privadas, fotos/áudios enviados em conversas e chamadas continuam usando a conexão WebRTC direta do aplicativo. O servidor apenas troca os dados temporários de negociação em `/signal`; não recebe o conteúdo dessas conversas. O novo banco PostgreSQL guarda contas, perfis, amizades e publicações do feed.

## Requisito importante: PostgreSQL

As contas e publicações precisam sobreviver a reinicializações e novas implantações. Por isso, configure um banco PostgreSQL persistente e a variável `DATABASE_URL` no serviço Node.js. Sem `DATABASE_URL`, o servidor ainda inicia a sinalização P2P, mas os endpoints sociais retornam `503`.

O servidor cria as tabelas automaticamente na primeira inicialização. Não é necessário executar SQL manualmente.

## Variáveis de ambiente

Configure no serviço Node.js:

| Variável | Obrigatória | Uso |
|---|---:|---|
| `DATABASE_URL` | Sim, para recursos sociais | URL de conexão PostgreSQL |
| `AUTH_SECRET` | Sim, com `DATABASE_URL` | Segredo privado com no mínimo 32 caracteres |
| `PORT` | Não | Porta HTTP fornecida pelo host; padrão 8080 |
| `WS_PATH` | Não | Caminho WebSocket; manter `/signal` |
| `PGSSL` | Não | Use `require` se a conexão PostgreSQL exigir SSL |
| `PGSSL_REJECT_UNAUTHORIZED` | Não | Padrão `true`; só use `false` se o provedor usar certificado não verificável e você confiar nele |
| `CORS_ORIGIN` | Não | `*` para o WebView/app; ou origens separadas por vírgula |
| `TRUST_PROXY` | Não | Padrão `0`; só use `1` com proxy confiável configurado |

**Não publique `AUTH_SECRET` nem a senha do PostgreSQL no GitHub.** Coloque os valores nas variáveis privadas do serviço de hospedagem. `AUTH_SECRET` deve permanecer igual entre implantações para não invalidar as sessões existentes.

## Implantação no Render

1. Crie um banco PostgreSQL persistente no Render.
2. Copie a URL de conexão do banco e adicione-a como `DATABASE_URL` nas variáveis do serviço Node.js.
3. Gere um segredo aleatório longo e adicione-o como `AUTH_SECRET`.
4. Se a conexão do banco exigir SSL, adicione `PGSSL=require`; caso contrário, mantenha `PGSSL=false`.
5. Substitua os arquivos do servidor antigo pelos arquivos deste pacote e faça a implantação.
6. Mantenha o comando de início `npm start` e o ambiente Node.js 18 ou superior.
7. Abra `/healthz`. O resultado deve mostrar `"database":"connected"` e `"inviteTtlSeconds":180`.

O endereço WebSocket configurado no aplicativo permanece no formato `wss://SEU-DOMINIO/signal`.

## Endpoints principais

Todas as rotas abaixo usam JSON. Exceto criação de conta e login, elas exigem `Authorization: Bearer TOKEN`.

### Conta e perfil

- `POST /api/auth/register` — `{ "name": "Nome", "password": "...", "confirmPassword": "..." }`
- `POST /api/auth/login` — `{ "miracode": "MIRA-0123456789", "password": "..." }`
- `GET /api/auth/me` — retorna a conta autenticada.
- `POST /api/auth/change-password` — `{ "currentPassword": "...", "newPassword": "...", "confirmPassword": "..." }`.
- `DELETE /api/auth/account` — exclui a conta após confirmar a senha.
- `PATCH /api/users/me` — atualiza `name`, `handle`, `about`, `miraculousId` e/ou `avatarUrl`.
- `GET /api/users/search?miracode=MIRA-0123456789` — pesquisa exata pelo Miracode.
- `GET /api/users/MIRA-0123456789` — consulta o perfil pelo Miracode.

### Publicações

- `GET /api/posts?limit=20` — feed; aceita cursor `before` retornado pela resposta.
- `POST /api/posts` — `{ "content": "Texto", "imageUrl": "https://..." }`.
- `PATCH /api/posts/ID` — edita a própria publicação.
- `DELETE /api/posts/ID` — remove a própria publicação.
- `POST /api/posts/ID/like` — curte.
- `DELETE /api/posts/ID/like` — remove a curtida.
- `GET /api/posts/ID/comments` — lista comentários.
- `POST /api/posts/ID/comments` — `{ "body": "Comentário" }`.
- `DELETE /api/comments/ID` — remove o próprio comentário.

### Amizades e segurança

- `GET /api/friends` — lista amigos.
- `GET /api/friends/requests` — convites recebidos.
- `POST /api/friends/requests` — `{ "miracode": "MIRA-0123456789" }`.
- `POST /api/friends/requests/ID/accept` ou `/reject` — responde ao convite.
- `DELETE /api/friends/requests/ID` — cancela convite enviado.
- `DELETE /api/friends/MIRA-0123456789` — remove amizade.
- `GET /api/blocks`, `POST /api/blocks`, `DELETE /api/blocks/MIRA-0123456789` — bloqueios.
- `POST /api/reports` — denuncia conta ou publicação.

## Observações sobre a integração com o aplicativo

Este pacote prepara o **backend**. Para que as telas do aplicativo realmente criem contas online, pesquisem Miracodes e exibam o feed, o `app.js` também precisa chamar esses endpoints e guardar o token de sessão com segurança. Publicar apenas o servidor não altera automaticamente os botões e telas do APK já instalado.

A criação de publicações aceita texto e uma URL de imagem HTTPS. Upload de arquivos de imagem diretamente para o servidor ainda não está incluído; para isso é necessário adicionar armazenamento de mídia próprio.

Como o cadastro não solicita e-mail ou telefone, esta versão não oferece recuperação de senha por e-mail/SMS. O usuário deve guardar o Miracode e a senha em local seguro.
