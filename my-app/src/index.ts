import db from "../database.json";

import { Hono } from 'hono';
import { HTTPException } from "hono/http-exception";
import { zValidator } from "@hono/zod-validator";
import z from "zod";
import { v4 } from "uuid";

const app = new Hono();

app.get('/', (c) => {
  return c.text("Hello World");
});

////// USERS //////

app.get("/users", (c) => {
  return c.json(db.users);
});

app.get("/users/:id", (c) => {
  const allUsers = db.users;
  const id = c.req.param("id");
  const userById = allUsers.find(u => u.id === id);

  if (!userById) {
    throw new HTTPException(404, { message: "User not found" });
  }

  return c.json(userById, 200);
});

///////// PRODUCT GET ////////////
interface Product {
  id: string,
  name: string,
  price: number,
}

function productTransform(product: Product) {
  const { id, ...rest } = product;
  return rest;
}

app.get("/products", (c) => {
  const allProducts = db.products.map(p => productTransform(p));
  return c.json(allProducts);
});


//////////// PRODUCT SCHEMAS ////////////
const productSchema = z.object({
  name: z.string().min(3).max(30),
  price: z.number().min(0).max(1000)
})

app.post(
  "/products",
  zValidator("json", productSchema),
  async (c) => {
    const body = await c.req.valid("json");
    db.products.push({
      id: v4(),
      name: body.name,
      price: body.price
    });
    return c.json({ message: "Create a new product" }, 201);
  });

app.put(
  "/products",
  zValidator("json", productSchema),
  async (c) => {
    const body = await c.req.valid("json");
    const idx = db.products.findIndex(p => p.name === body.name);

    if (idx === -1) {
      throw new HTTPException(404, { message: "Product not found" });
    }

    db.products[idx] = { ...db.products[idx], ...body };

    return c.json(db.products[idx]);
  }
)

app.delete(
  "/products/:name",
  async (c) => {
    const name = c.req.param("name")
    const index = db.products.findIndex(p => p.name === name)

    if (index === -1) {
      throw new HTTPException(404, { message: "Product not found" })
    }

    db.products.splice(index, 1)
    return c.json(204)
  }
)

///////////// ORDERS ////////////////////
app.get("/orders", (c) => {
  const id = c.req.query("id");
  const orders = db.orders.find(o => o.id === id);

  if (!orders) {
    throw new HTTPException(404, { message: "Orders not found" })
  }
  return c.json(orders);
});


export default app;
