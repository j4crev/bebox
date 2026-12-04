-- Declarative rodedb [store] schema for `commerce-store`.
-- Verified offline by `bebox check` and `bebox plan`; additive edits apply live on hot-deploy.

CREATE TABLE products (
    id INT PRIMARY KEY,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    price_cents INT NOT NULL,
    embedding JSON
);

CREATE INDEX idx_products_category ON products (category);
CREATE FULLTEXT INDEX idx_products_desc_fts ON products (description);
CREATE VECTOR INDEX idx_products_emb_vec ON products (embedding) DIMENSIONS 4 METRIC COSINE;

CREATE TABLE orders (
    id INT PRIMARY KEY,
    account_id INT NOT NULL,
    product_id INT NOT NULL,
    total_cents INT NOT NULL
);

CREATE INDEX idx_orders_account ON orders (account_id);

-- Live transactional projection target for `dimedb.accounts` (`[[store.projection]]`).
CREATE TABLE account_views (
    id INT PRIMARY KEY,
    data JSON NOT NULL
);
