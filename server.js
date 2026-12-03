require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const path = require("path");

if (!process.env.JWT_SECRET) {
  console.error("Configure JWT_SECRET no arquivo .env antes de iniciar.");
  process.exit(1);
}

const app = express();
const db = new Database(path.join(__dirname, "cjrio.db"));
db.pragma("journal_mode = WAL");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','commercial'))
);
CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  description TEXT DEFAULT '',
  price_cents INTEGER NOT NULL CHECK(price_cents >= 0),
  stock INTEGER NOT NULL DEFAULT 0 CHECK(stock >= 0),
  image_url TEXT DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS nuvemshop_stores (
  store_id TEXT PRIMARY KEY,
  access_token TEXT NOT NULL,
  scope TEXT DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({ origin: true }));
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

function seedUser(name, email, password, role) {
  if (!name && !email && !password) return;
  if (!name || !email || !password) {
    console.warn(`Seed ignorado para "${role}": verifique nome, e-mail e senha no .env.`);
    return;
  }
  const normalizedEmail = String(email).toLowerCase().trim();
  const exists = db.prepare("SELECT id FROM users WHERE email = ?").get(normalizedEmail);
  if (!exists) {
    const hash = bcrypt.hashSync(String(password), 12);
    db.prepare("INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?,?)")
      .run(String(name).trim(), normalizedEmail, hash, role);
  }
}

seedUser(process.env.ADMIN_NAME, process.env.ADMIN_EMAIL, process.env.ADMIN_PASSWORD, "admin");
seedUser(process.env.SALES_NAME, process.env.SALES_EMAIL, process.env.SALES_PASSWORD, "commercial");

function parsePositiveInt(value) {
  const num = Number(value);
  return Number.isInteger(num) && num > 0 ? num : null;
}

function formatProduct(p) {
  if (!p) return null;
  return { ...p, price: p.price_cents / 100 };
}

function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Faça login para continuar." });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Acesso permitido somente ao administrador." });
  }
  next();
}

function commercialOrAdmin(req, res, next) {
  if (req.user.role !== "admin" && req.user.role !== "commercial") {
    return res.status(403).json({ error: "Acesso permitido somente ao comercial ou administrador." });
  }
  next();
}

function validProduct(body, { allowActive = false } = {}) {
  const name = String(body.name || "").trim();
  const category = String(body.category || "").trim();
  const price = Number(body.price);
  const stock = Number(body.stock);
  if (!name || !category || !Number.isFinite(price) || price < 0 || !Number.isInteger(stock) || stock < 0) {
    return null;
  }

  let active = 1;
  if (allowActive && body.active !== undefined) {
    if (body.active === true || body.active === 1 || body.active === "1") {
      active = 1;
    } else if (body.active === false || body.active === 0 || body.active === "0") {
      active = 0;
    } else {
      return null;
    }
  }

  return {
    name,
    category,
    description: String(body.description || "").trim(),
    price_cents: Math.round(price * 100),
    stock,
    image_url: String(body.image_url || "").trim(),
    active
  };
}

app.post("/api/auth/login", (req, res) => {
  const email = String(req.body.email || "").toLowerCase().trim();
  const password = String(req.body.password || "");
  const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    return res.status(401).json({ error: "E-mail ou senha incorretos." });
  }
  const token = jwt.sign(
    { id: user.id, name: user.name, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: "8h" }
  );
  res.json({ token, user: { name: user.name, email: user.email, role: user.role } });
});

app.get("/api/me", auth, (req, res) => res.json({ user: req.user }));

app.get("/api/products", (req, res) => {
  const products = db
    .prepare("SELECT id,name,category,description,price_cents,stock,image_url,active FROM products WHERE active=1 ORDER BY created_at DESC")
    .all();
  res.json(products.map(formatProduct));
});

// Comercial e administrador podem consultar estoque, preços e fotos.
app.get("/api/admin/products", auth, commercialOrAdmin, (req, res) => {
  const products = db
    .prepare("SELECT id,name,category,description,price_cents,stock,image_url,active FROM products ORDER BY created_at DESC")
    .all();
  res.json(products.map(formatProduct));
});

// Comercial e administrador podem dar baixa no estoque (ex.: venda de 1 ou mais unidades).
app.patch("/api/admin/products/:id/stock-out", auth, commercialOrAdmin, (req, res) => {
  const id = parsePositiveInt(req.params.id);
  if (!id) {
    return res.status(400).json({ error: "ID do produto inválido." });
  }

  const rawQuantity = req.body && req.body.quantity !== undefined ? req.body.quantity : 1;
  const quantity = parsePositiveInt(rawQuantity);
  if (!quantity) {
    return res.status(400).json({ error: "Informe uma quantidade válida (número inteiro maior que zero)." });
  }

  const product = db
    .prepare("SELECT id,name,category,description,price_cents,stock,image_url,active FROM products WHERE id = ?")
    .get(id);
  if (!product) {
    return res.status(404).json({ error: "Produto não encontrado." });
  }
  if (!product.active) {
    return res.status(400).json({ error: "Não é possível dar baixa em um produto inativo." });
  }
  if (product.stock < quantity) {
    return res.status(400).json({
      error: `Estoque insuficiente. Disponível: ${product.stock}.`
    });
  }

  const updateStock = db.transaction((productId, qty) => {
    const updated = db
      .prepare("UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?")
      .run(qty, productId, qty);
    if (!updated.changes) return null;
    return db
      .prepare("SELECT id,name,category,description,price_cents,stock,image_url,active FROM products WHERE id = ?")
      .get(productId);
  });

  const updatedProduct = updateStock(id, quantity);
  if (!updatedProduct) {
    return res.status(409).json({ error: "Não foi possível concluir a baixa de estoque. Tente novamente." });
  }

  res.json({
    message: `Baixa de ${quantity} unidade(s) registrada com sucesso.`,
    product: formatProduct(updatedProduct)
  });
});

// Somente administrador pode cadastrar, alterar ou excluir produtos.
app.post("/api/admin/products", auth, adminOnly, (req, res) => {
  const p = validProduct(req.body);
  if (!p) {
    return res.status(400).json({ error: "Informe nome, categoria, preço e estoque válidos." });
  }
  const result = db
    .prepare("INSERT INTO products (name,category,description,price_cents,stock,image_url) VALUES (@name,@category,@description,@price_cents,@stock,@image_url)")
    .run(p);
  res.status(201).json({ id: result.lastInsertRowid, message: "Produto cadastrado." });
});

app.put("/api/admin/products/:id", auth, adminOnly, (req, res) => {
  const id = parsePositiveInt(req.params.id);
  if (!id) {
    return res.status(400).json({ error: "ID do produto inválido." });
  }
  const existing = db.prepare("SELECT active FROM products WHERE id = ?").get(id);
  if (!existing) {
    return res.status(404).json({ error: "Produto não encontrado." });
  }

  const p = validProduct(
    { ...req.body, active: req.body.active !== undefined ? req.body.active : existing.active },
    { allowActive: true }
  );
  if (!p) {
    return res.status(400).json({ error: "Dados do produto inválidos." });
  }

  db.prepare("UPDATE products SET name=@name,category=@category,description=@description,price_cents=@price_cents,stock=@stock,image_url=@image_url,active=@active WHERE id=@id")
    .run({ ...p, id });
  res.json({ message: "Produto atualizado." });
});

app.delete("/api/admin/products/:id", auth, adminOnly, (req, res) => {
  const id = parsePositiveInt(req.params.id);
  if (!id) {
    return res.status(400).json({ error: "ID do produto inválido." });
  }
  const result = db.prepare("DELETE FROM products WHERE id = ?").run(id);
  if (!result.changes) {
    return res.status(404).json({ error: "Produto não encontrado." });
  }
  res.json({ message: "Produto excluído." });
});

// Callback OAuth configurado na Nuvemshop:
// https://loja-cj-rio.onrender.com/auth/nuvemshop/callback
app.get("/auth/nuvemshop/callback", async (req, res) => {
  try {
    const code = String(req.query.code || "").trim();
    if (!code) {
      return res.status(400).send("Código de autorização não recebido.");
    }

    const clientId = process.env.NUVEMSHOP_CLIENT_ID;
    const clientSecret = process.env.NUVEMSHOP_CLIENT_SECRET;
    if (!clientId || !clientSecret) {
      return res.status(500).send("NUVEMSHOP_CLIENT_ID ou NUVEMSHOP_CLIENT_SECRET não configurados.");
    }

    const response = await fetch("https://www.tiendanube.com/apps/authorize/token", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "CJ Rio Integracao (55778)"
      },
      body: JSON.stringify({
        client_id: clientId,
        client_secret: clientSecret,
        grant_type: "authorization_code",
        code
      })
    });

    const data = await response.json();
    if (!response.ok || !data.access_token || !data.user_id) {
      console.error("Erro no token Nuvemshop:", data);
      return res.status(400).send("Falha ao trocar o código pelo access_token.");
    }

    const storeId = String(data.user_id);
    db.prepare(`
      INSERT INTO nuvemshop_stores (store_id, access_token, scope, updated_at)
      VALUES (?, ?, ?, CURRENT_TIMESTAMP)
      ON CONFLICT(store_id) DO UPDATE SET
        access_token = excluded.access_token,
        scope = excluded.scope,
        updated_at = CURRENT_TIMESTAMP
    `).run(storeId, data.access_token, String(data.scope || ""));

    return res.send(`Loja ${storeId} conectada com sucesso à CJ Rio!`);
  } catch (err) {
    console.error("Erro no callback Nuvemshop:", err);
    return res.status(500).send("Erro interno ao concluir conexão com a Nuvemshop.");
  }
});

app.get("/api/health", (req, res) => res.json({ status: "ok", loja: "CJ Rio" }));

const port = Number(process.env.PORT || 3000);
// 1. Rota para registrar o webhook de pedido pago na Nuvemshop
app.post("/api/nuvemshop/register-webhook", (req, res) => {
  try {
    // Ajuste o nome da tabela/colunas se no seu banco for diferente do sync-products
    const store = db.prepare("SELECT * FROM nuvemshop_stores ORDER BY id DESC LIMIT 1").get();
    if (!store || !store.store_id || !store.access_token) {
      return res.status(400).json({ error: "Loja da Nuvemshop não conectada." });
    }

    const webhookUrl = "https://loja-cj-rio.onrender.com/webhooks/nuvemshop/orders";

    fetch(`https://api.tiendanube.com/v1/${store.store_id}/webhooks`, {
      method: "POST",
      headers: {
        "Authentication": `bearer ${store.access_token}`,
        "User-Agent": "CJ Rio (contato@cjrio.com.br)",
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        event: "order/paid",
        url: webhookUrl
      })
    })
      .then(async (r) => {
        const data = await r.json();
        if (!r.ok) {
          return res.status(r.status).json({ error: "Erro ao registrar webhook na Nuvemshop", details: data });
        }
        return res.json({ message: "Webhook order/paid registrado com sucesso!", webhook: data });
      })
      .catch((err) => {
        console.error("Erro no fetch do webhook:", err);
        res.status(500).json({ error: "Falha interna ao registrar webhook." });
      });
  } catch (err) {
    console.error("Erro na rota register-webhook:", err);
    res.status(500).json({ error: "Erro no servidor." });
  }
});

// 2. Rota que recebe a notificação quando um pedido for pago na Nuvemshop
app.post("/webhooks/nuvemshop/orders", (req, res) => {
  console.log("Webhook recebido da Nuvemshop:", JSON.stringify(req.body));
  res.status(200).send("OK");
});
app.listen(port, () => console.log(`CJ Rio backend rodando em http://localhost:${port}`));
try {
  db.exec("ALTER TABLE products ADD COLUMN nuvemshop_product_id TEXT");
} catch {
  // Coluna já existe
}
db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_products_nuvemshop_id ON products(nuvemshop_product_id)");

// Importa e atualiza produtos da Nuvemshop no banco local
app.post("/api/nuvemshop/sync-products", auth, adminOnly, async (req, res) => {
  try {
    const store = db
      .prepare("SELECT store_id, access_token FROM nuvemshop_stores ORDER BY updated_at DESC LIMIT 1")
      .get();

    if (!store) {
      return res.status(400).json({ error: "Nenhuma loja Nuvemshop conectada." });
    }

    const response = await fetch(`https://api.nuvemshop.com.br/v1/${store.store_id}/products`, {
      headers: {
        "Authentication": `bearer ${store.access_token}`,
        "User-Agent": "CJ Rio Integracao (55778)",
        "Content-Type": "application/json"
      }
    });

    const nuvemProducts = await response.json();
    if (!response.ok || !Array.isArray(nuvemProducts)) {
      console.error("Erro ao buscar produtos Nuvemshop:", nuvemProducts);
      return res.status(400).json({ error: "Falha ao consultar produtos na Nuvemshop." });
    }

    const upsertStmt = db.prepare(`
      INSERT INTO products (name, category, description, price_cents, stock, image_url, active, nuvemshop_product_id)
      VALUES (@name, @category, @description, @price_cents, @stock, @image_url, @active, @nuvemshop_product_id)
      ON CONFLICT(nuvemshop_product_id) DO UPDATE SET
        name = excluded.name,
        category = excluded.category,
        description = excluded.description,
        price_cents = excluded.price_cents,
        stock = excluded.stock,
        image_url = excluded.image_url,
        active = excluded.active
    `);

    let count = 0;
    const syncMany = db.transaction((items) => {
      for (const item of items) {
        const name = typeof item.name === "object"
          ? (item.name.pt || Object.values(item.name)[0] || "Sem nome")
          : String(item.name || "Sem nome");
        const rawDesc = typeof item.description === "object"
          ? (item.description.pt || Object.values(item.description)[0] || "")
          : String(item.description || "");
        const description = rawDesc.replace(/<[^>]*>/g, "").trim();
        const category = Array.isArray(item.categories) && item.categories[0]?.name
          ? (typeof item.categories[0].name === "object" ? (item.categories[0].name.pt || "Geral") : String(item.categories[0].name))
          : "Nuvemshop";
        const variant = Array.isArray(item.variants) && item.variants[0] ? item.variants[0] : {};
        const priceCents = Math.round((Number(variant.price) || 0) * 100);
        const stock = Number.isInteger(variant.stock) ? Math.max(0, variant.stock) : 0;
        const imageUrl = Array.isArray(item.images) && item.images[0]?.src ? String(item.images[0].src) : "";

        upsertStmt.run({
          name: name.trim(),
          category: category.trim(),
          description,
          price_cents: priceCents,
          stock,
          image_url: imageUrl,
          active: item.published ? 1 : 0,
          nuvemshop_product_id: String(item.id)
        });
        count++;
      }
    });

    syncMany(nuvemProducts);
    return res.json({ message: `${count} produto(s) sincronizado(s) com sucesso.` });
  } catch (err) {
    console.error("Erro na sincronização:", err);
    return res.status(500).json({ error: "Erro interno ao sincronizar produtos." });
  }
});