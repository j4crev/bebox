-- Declarative rodedb [sql] schema for `order-workflows`.

CREATE TABLE orders (
    id INT PRIMARY KEY,
    customer TEXT NOT NULL,
    total_cents INT NOT NULL,
    status TEXT NOT NULL,
    receipt_sent INT NOT NULL
);

CREATE TABLE digests (
    id INT PRIMARY KEY,
    order_count INT NOT NULL,
    recorded_at_ms INT NOT NULL
);
