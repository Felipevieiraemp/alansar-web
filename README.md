# Al Ansar — Web (Início & Doação)

Página principal do SaaS do **Al Ansar Centro Islâmico de POA**.

## Stack
- HTML estático + Tailwind (Play CDN) + Material Symbols
- Fonts: Cormorant Garamond (display) + Lato (body)
- Servido por `nginx:alpine` via Docker Compose (porta host `8083`)

## Seções
- Hero (Início & Doação)
- Horários das 5 orações (destaque da próxima oração via JS)
- Versículo do dia
- Card do Sheikh (WhatsApp, grupo, Pix copiável)
- Feed filtrável (Anúncios / Vídeos / Lições) com curtir, estrelas e favoritos
- Doação (chave Pix com botão copiar)

## Deploy
Gerenciado pelo Coolify (projeto **ALAnsar Centro Islamico de poa**), app `alansar-web`,
fonte: repositório público GitHub `Felipevieiraemp/alansar-web` (branch `main`).

##/placeholders
- Chave Pix (`doacoes@alansarpoa.org.br`), links de WhatsApp/grupo e horários de oração
  são **placeholders** — substituir pelos dados reais do centro.
