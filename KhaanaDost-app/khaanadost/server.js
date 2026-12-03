/* KhaanaDost backend: OTP login, restaurants, orders.
   Uses only built-in Node.js modules (Node 18+), so no npm install is needed. */
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const PUBLIC = path.join(__dirname, "public");
const DATA_FILE = path.join(__dirname, "data.json");
const DELIVERY = 25;
const OTP_TTL = 5 * 60 * 1000;      // OTP valid for 5 minutes
const RESEND_GAP = 30 * 1000;       // wait 30s between OTP requests
const MAX_TRIES = 5;                // wrong guesses allowed per OTP
const STEP_MS = Number(process.env.STEP_MS || 20000); // demo: status changes every 20s
const COUPONS = { DOST50: { min: 199, off: 50 } };

const MIME = {
  ".html": "text/html", ".js": "application/javascript", ".css": "text/css",
  ".json": "application/json", ".webmanifest": "application/manifest+json",
  ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon"
};

/* ---------- RESTAURANTS (menu: [id, name, price, veg 1/0]) ---------- */
const RESTAURANTS = [
  { id:"r1", name:"Biryani Bahar", cat:"Biryani", cuisine:"Biryani, Mughlai", rating:4.5, time:30, price:300, offer:"Flat ₹50 OFF", emoji:"🍛", color:"#f59e0b",
    menu:[["b1","Chicken Dum Biryani",249,0],["b2","Mutton Biryani",329,0],["b3","Veg Biryani",199,1],["b4","Chicken 65 Starter",179,0],["b5","Raita",49,1],["b6","Gulab Jamun",60,1]] },
  { id:"r2", name:"Pizza Piazza", cat:"Pizza", cuisine:"Pizza, Italian", rating:4.3, time:35, price:400, offer:"Buy 1 Get 1 Garlic Bread", emoji:"🍕", color:"#ef4444",
    menu:[["p1","Margherita Pizza",249,1],["p2","Peppy Paneer Pizza",329,1],["p3","Chicken Tikka Pizza",379,0],["p4","Garlic Bread",129,1],["p5","Choco Lava Cake",149,1]] },
  { id:"r3", name:"Dosa Corner", cat:"South Indian", cuisine:"South Indian, Breakfast", rating:4.6, time:20, price:150, offer:"20% OFF upto ₹60", emoji:"🥞", color:"#d97706",
    menu:[["d1","Masala Dosa",99,1],["d2","Rava Dosa",119,1],["d3","Idli Sambar (2 pcs)",79,1],["d4","Medu Vada",69,1],["d5","Filter Coffee",39,1]] },
  { id:"r4", name:"Burger Bhai", cat:"Burgers", cuisine:"Burgers, Fast Food", rating:4.1, time:25, price:250, offer:"Free Fries on ₹199+", emoji:"🍔", color:"#16a34a",
    menu:[["u1","Classic Veg Burger",99,1],["u2","Double Cheese Burger",219,1],["u3","Chicken Zinger Burger",169,0],["u4","Peri Peri Fries",89,1],["u5","Cold Coffee",129,1]] },
  { id:"r5", name:"Wok Express", cat:"Chinese", cuisine:"Chinese, Asian", rating:4.2, time:40, price:350, offer:"Free Delivery", emoji:"🥡", color:"#e11d48",
    menu:[["w1","Veg Hakka Noodles",149,1],["w2","Chicken Schezwan Fried Rice",189,0],["w3","Veg Manchurian",169,1],["w4","Chilli Chicken",219,0],["w5","Veg Spring Rolls",129,1]] },
  { id:"r6", name:"Sweet Tooth", cat:"Desserts", cuisine:"Desserts, Bakery", rating:4.7, time:15, price:200, offer:"Buy 2 Get 10% OFF", emoji:"🍰", color:"#db2777",
    menu:[["s1","Chocolate Brownie",129,1],["s2","Rasmalai (2 pcs)",99,1],["s3","Black Forest Pastry",89,1],["s4","Chocolate Shake",149,1]] },
  { id:"r7", name:"Thali Ghar", cat:"Thali", cuisine:"North Indian, Thali", rating:4.4, time:30, price:250, offer:"Extra Roti Free", emoji:"🍱", color:"#65a30d",
    menu:[["t1","Veg Thali",179,1],["t2","Non-Veg Thali",249,0],["t3","Paneer Butter Masala",159,1],["t4","Extra Roti",15,1]] }
];
RESTAURANTS.forEach(r => {
  r.items = r.menu.map(([id,name,price,veg]) => ({ id, name, price, veg: !!veg }));
});

/* ---------- DATA (users, sessions, orders) ---------- */
let db = { users: {}, orders: [], sessions: {} };
if (fs.existsSync(DATA_FILE)) {
  try { db = JSON.parse(fs.readFileSync(DATA_FILE, "utf8")); } catch (e) { console.error("data.json unreadable, starting fresh"); }
}
function save() { fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2)); }

const otps = new Map(); // phone -> { code, sentAt, exp, tries }

/* ---------- SMS / OTP DELIVERY ---------- */
// If MSG91 keys are set, a real SMS is sent. Otherwise the OTP is only printed
// on the server console and (outside production) shown on the login screen.
async function deliverOtp(phone, code) {
  if (process.env.MSG91_AUTH_KEY && process.env.MSG91_TEMPLATE_ID) {
    const r = await fetch("https://control.msg91.com/api/v5/otp", {
      method: "POST",
      headers: { "authkey": process.env.MSG91_AUTH_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ template_id: process.env.MSG91_TEMPLATE_ID, mobile: "91" + phone, otp: code })
    });
    if (!r.ok) throw new Error("SMS provider rejected the request");
    return true; // sent by SMS
  }
  console.log(`[DEMO OTP] +91 ${phone} -> ${code}`);
  return false; // demo mode, not sent by SMS
}

/* ---------- HELPERS ---------- */
function send(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise(resolve => {
    let data = "";
    req.on("data", c => { data += c; if (data.length > 100000) req.destroy(); });
    req.on("end", () => { try { resolve(data ? JSON.parse(data) : {}); } catch (e) { resolve({}); } });
  });
}
const publicUser = u => ({ phone: u.phone, name: u.name || "" });
const publicRest = r => ({ id:r.id, name:r.name, cat:r.cat, cuisine:r.cuisine, rating:r.rating, time:r.time, price:r.price, offer:r.offer, emoji:r.emoji, color:r.color, items:r.items });
function orderView(o) {
  const r = RESTAURANTS.find(x => x.id === o.rest) || { name: "Restaurant", emoji: "🍽️" };
  return { id:o.id, restName:r.name, emoji:r.emoji, items:o.items, sub:o.sub, delivery:o.delivery, tax:o.tax,
    discount:o.discount, total:o.total, address:o.address, pay:o.pay, ts:o.ts,
    status: Math.min(3, Math.floor((Date.now() - o.ts) / STEP_MS)) };
}

/* ---------- API ---------- */
async function api(req, res, url) {
  const body = (req.method === "POST" || req.method === "PATCH") ? await readBody(req) : {};
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  const phone = db.sessions[token];
  const user = phone && db.users[phone];
  const needLogin = () => { if (!user) { send(res, 401, { error: "Please login again" }); return false; } return true; };

  if (url === "/api/health") return send(res, 200, { ok: true });

  if (url === "/api/restaurants" && req.method === "GET")
    return send(res, 200, { restaurants: RESTAURANTS.map(publicRest) });

  /* --- auth --- */
  if (url === "/api/auth/send-otp" && req.method === "POST") {
    const ph = String(body.phone || "").replace(/\D/g, "");
    if (!/^[6-9]\d{9}$/.test(ph)) return send(res, 400, { error: "Enter a valid 10-digit mobile number" });
    const prev = otps.get(ph);
    if (prev && Date.now() - prev.sentAt < RESEND_GAP) return send(res, 429, { error: "Please wait a few seconds before requesting another OTP" });
    const code = String(crypto.randomInt(100000, 1000000));
    otps.set(ph, { code, sentAt: Date.now(), exp: Date.now() + OTP_TTL, tries: 0 });
    let sentBySms;
    try { sentBySms = await deliverOtp(ph, code); }
    catch (e) { console.error(e); return send(res, 502, { error: "Could not send OTP. Please try again." }); }
    const showCode = !sentBySms && process.env.NODE_ENV !== "production";
    return send(res, 200, { ok: true, devOtp: showCode ? code : undefined });
  }

  if (url === "/api/auth/verify-otp" && req.method === "POST") {
    const ph = String(body.phone || "").replace(/\D/g, "");
    const entry = otps.get(ph);
    if (!entry || Date.now() > entry.exp) return send(res, 400, { error: "OTP expired. Please request a new one." });
    if (!db.users[ph] && !String(body.name || "").trim())
      return send(res, 400, { error: "Please enter your name to create your account" });
    entry.tries++;
    if (entry.tries > MAX_TRIES) { otps.delete(ph); return send(res, 429, { error: "Too many wrong attempts. Request a new OTP." }); }
    if (String(body.code || "").trim() !== entry.code) return send(res, 400, { error: "Incorrect OTP" });
    otps.delete(ph);
    const isNew = !db.users[ph];
    if (isNew) db.users[ph] = { phone: ph, name: String(body.name).trim().slice(0, 40), createdAt: Date.now() };
    else if (!db.users[ph].name && body.name) db.users[ph].name = String(body.name).trim().slice(0, 40);
    const newToken = crypto.randomBytes(24).toString("hex");
    db.sessions[newToken] = ph;
    save();
    return send(res, 200, { token: newToken, user: publicUser(db.users[ph]), isNew });
  }

  if (url === "/api/auth/logout" && req.method === "POST") {
    if (token) { delete db.sessions[token]; save(); }
    return send(res, 200, { ok: true });
  }

  /* --- profile --- */
  if (url === "/api/me" && req.method === "GET") {
    if (!needLogin()) return;
    return send(res, 200, { user: publicUser(user) });
  }
  if (url === "/api/me" && req.method === "PATCH") {
    if (!needLogin()) return;
    const name = String(body.name || "").trim().slice(0, 40);
    if (!name) return send(res, 400, { error: "Name cannot be empty" });
    user.name = name; save();
    return send(res, 200, { user: publicUser(user) });
  }

  /* --- orders --- */
  if (url === "/api/orders" && req.method === "GET") {
    if (!needLogin()) return;
    const mine = db.orders.filter(o => o.phone === phone).sort((a, b) => b.ts - a.ts).map(orderView);
    return send(res, 200, { orders: mine });
  }
  if (url === "/api/orders" && req.method === "POST") {
    if (!needLogin()) return;
    const r = RESTAURANTS.find(x => x.id === body.rest);
    if (!r) return send(res, 400, { error: "Restaurant not found" });
    const address = String(body.address || "").trim();
    if (address.length < 8) return send(res, 400, { error: "Please enter a complete delivery address" });
    if (!["UPI", "Card", "COD"].includes(body.pay)) return send(res, 400, { error: "Choose a payment method" });
    // Prices are always taken from the server's menu, never from the client.
    const items = (Array.isArray(body.items) ? body.items : []).map(it => {
      const m = r.items.find(x => x.id === it.id);
      const qty = Math.floor(Number(it.qty));
      if (!m || !(qty > 0)) return null;
      return { id: m.id, name: m.name, price: m.price, qty: Math.min(qty, 20), veg: m.veg };
    }).filter(Boolean);
    if (!items.length) return send(res, 400, { error: "Your cart is empty" });
    const sub = items.reduce((a, i) => a + i.price * i.qty, 0);
    const c = COUPONS[String(body.coupon || "").toUpperCase()];
    const discount = c && sub >= c.min ? c.off : 0;
    const tax = Math.round(sub * 0.05);
    const order = {
      id: "KD" + String(Date.now()).slice(-6) + crypto.randomInt(10, 99),
      phone, rest: r.id, items, sub, delivery: DELIVERY, tax, discount,
      total: sub + DELIVERY + tax - discount, address, pay: body.pay, ts: Date.now()
    };
    db.orders.push(order); save();
    return send(res, 201, { order: orderView(order) });
  }

  return send(res, 404, { error: "Not found" });
}

/* ---------- STATIC FILES ---------- */
function serveStatic(req, res, urlPath) {
  let p = decodeURIComponent(urlPath.split("?")[0]);
  if (p === "/") p = "/index.html";
  const file = path.normalize(path.join(PUBLIC, p));
  if (!file.startsWith(PUBLIC)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, data) => {
    if (err) {
      // Unknown paths fall back to the app (single-page app)
      return fs.readFile(path.join(PUBLIC, "index.html"), (e2, d2) => {
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end(d2);
      });
    }
    res.writeHead(200, { "Content-Type": MIME[path.extname(file)] || "application/octet-stream", "Cache-Control": "no-cache" });
    res.end(data);
  });
}

http.createServer(async (req, res) => {
  const url = req.url.split("?")[0];
  try {
    if (url.startsWith("/api/")) return await api(req, res, url);
    return serveStatic(req, res, req.url);
  } catch (e) {
    console.error(e);
    send(res, 500, { error: "Server error. Please try again." });
  }
}).listen(PORT, () => console.log(`KhaanaDost running at http://localhost:${PORT}`));
