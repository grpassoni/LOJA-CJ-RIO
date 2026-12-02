# CJ Rio — backend inicial

Este projeto é um ponto de partida funcional para gerenciar produtos e estoque localmente.

## O que já funciona
- Login separado para administrador e comercial.
- Administrador: cadastrar, editar e excluir produtos.
- Comercial: consultar produtos, preços e estoque (somente leitura).
- Banco de dados SQLite criado automaticamente.
- Endpoint público de produtos: `GET /api/products`.

## Requisitos
- Node.js 20 ou superior.

## Instalação
1. Extraia o ZIP.
2. Abra um terminal dentro da pasta `cj_rio_backend`.
3. Execute `npm install`.
4. Copie `.env.example` para `.env`.
5. Altere `JWT_SECRET`, e-mails e senhas no `.env`.
6. Execute `npm start`.
7. Acesse `http://localhost:3000/painel.html`.

As contas são criadas na primeira inicialização se ainda não existirem. Se mudar as senhas no `.env` depois da criação, será necessário recriar o banco `cjrio.db` (isso apaga os dados cadastrados) ou implementar uma rotina de troca de senha.

## Entrega própria
A operação pode começar com entrega própria na cidade. Na próxima etapa, o checkout deve permitir escolher retirada/entrega local e registrar endereço, taxa (se houver), telefone e instruções. A taxa e a área atendida devem ser definidas pela loja.

## Importante antes de publicar
Este é um backend inicial para desenvolvimento/testes, não uma loja pronta para receber pagamentos reais. Antes de colocar na internet, configure HTTPS, CORS restrito ao domínio oficial, política de senhas, backups, recuperação de acesso, validação de imagens e proteção contra abuso. Pagamento online, checkout, gestão de pedidos, integração WhatsApp e conexão do front-end ainda precisam ser implementados.
