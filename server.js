const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const path = require("path");

const app = express();

app.set("trust proxy", 1);
app.use(express.json({ limit: "200kb" }));
app.use(express.static(path.join(__dirname, "public")));

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL environment variable is missing");
  process.exit(1);
}

if (!process.env.JWT_SECRET) {
  console.error("JWT_SECRET environment variable is missing");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: !process.env.DATABASE_URL.includes("localhost")
    ? { rejectUnauthorized: false }
    : false,
  options: "-c search_path=apni_sawari,public"
});

pool.on("error", (error) => {
  console.error("Unexpected database pool error:", error);
});

const SECRET = process.env.JWT_SECRET;

async function initDb() {
  // Apni Sawari ke liye alag schema banayein.
  await pool.query("CREATE SCHEMA IF NOT EXISTS apni_sawari");

  // Tables sirf apni_sawari schema mein banengi.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      phone TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL
        CHECK (role IN ('passenger', 'driver', 'admin')),
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS rides (
      id SERIAL PRIMARY KEY,
      driver_id INTEGER NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,
      origin TEXT NOT NULL,
      destination TEXT NOT NULL,
      travel_date DATE NOT NULL,
      travel_time TEXT NOT NULL,
      fare NUMERIC(10,2) NOT NULL CHECK (fare >= 0),
      seats_total INTEGER NOT NULL CHECK (seats_total > 0),
      seats_available INTEGER NOT NULL CHECK (seats_available >= 0),
      vehicle TEXT NOT NULL DEFAULT 'Auto',
      notes TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS live_autos (
      id SERIAL PRIMARY KEY,
      driver_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      origin TEXT NOT NULL,
      destination TEXT NOT NULL,
      pickup_location TEXT NOT NULL,
      travel_date DATE NOT NULL,
      fare NUMERIC(10,2) CHECK (fare >= 0),
      vehicle TEXT NOT NULL DEFAULT 'Auto',
      available_until TIMESTAMPTZ NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS live_autos_route_date_idx
      ON live_autos (travel_date, available_until);

    CREATE TABLE IF NOT EXISTS bookings (
      id SERIAL PRIMARY KEY,
      ride_id INTEGER NOT NULL
        REFERENCES rides(id) ON DELETE CASCADE,
      passenger_id INTEGER NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,
      seats INTEGER NOT NULL CHECK (seats > 0),
      status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN (
          'pending', 'accepted', 'rejected',
          'cancelled', 'completed'
        )),
      created_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE (ride_id, passenger_id)
    );
  `);

  console.log("Apni Sawari database tables are ready.");
}

function auth(req, res, next) {
  try {
    const header = req.headers.authorization || "";

    if (!header.startsWith("Bearer ")) {
      throw new Error("Missing token");
    }

    req.user = jwt.verify(header.slice(7), SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Login required" });
  }
}

function role(...allowedRoles) {
  return (req, res, next) => {
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: "Permission denied" });
    }

    next();
  };
}

function safeUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    phone: user.phone,
    role: user.role
  };
}

// API health check
app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({
      ok: true,
      database: true,
      app: "Apni Sawari"
    });
  } catch (error) {
    console.error("Health check failed:", error.message);

    res.status(503).json({
      ok: false,
      database: false
    });
  }
});

// Register
app.post("/api/register", async (req, res) => {
  try {
    const {
      name,
      email,
      phone,
      password,
      role: userRole
    } = req.body || {};

    if (
      !name || !email || !phone ||
      typeof password !== "string" ||
      password.length < 6
    ) {
      return res.status(400).json({
        error: "Name, email, phone and password (minimum 6 characters) are required"
      });
    }

    if (!["passenger", "driver"].includes(userRole)) {
      return res.status(400).json({
        error: "Choose passenger or driver"
      });
    }

    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users
       (name, email, phone, password_hash, role)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING *`,
      [
        name.trim(),
        email.trim().toLowerCase(),
        phone.trim(),
        hash,
        userRole
      ]
    );

    const user = safeUser(result.rows[0]);

    res.status(201).json({
      token: jwt.sign(user, SECRET, { expiresIn: "7d" }),
      user
    });
  } catch (error) {
    console.error("Registration error:", error.message);

    res.status(400).json({
      error: error.code === "23505"
        ? "This email is already registered"
        : "Could not register"
    });
  }
});

// Login
app.post("/api/login", async (req, res) => {
  try {
    const email = String(req.body?.email || "")
      .trim()
      .toLowerCase();

    const result = await pool.query(
      "SELECT * FROM users WHERE email = $1",
      [email]
    );

    if (
      !result.rowCount ||
      !(await bcrypt.compare(
        req.body?.password || "",
        result.rows[0].password_hash
      ))
    ) {
      return res.status(401).json({
        error: "Incorrect email or password"
      });
    }

    const user = safeUser(result.rows[0]);

    res.json({
      token: jwt.sign(user, SECRET, { expiresIn: "7d" }),
      user
    });
  } catch (error) {
    console.error("Login error:", error.message);
    res.status(500).json({ error: "Login failed" });
  }
});

// Current user
app.get("/api/me", auth, (req, res) => {
  res.json({ user: req.user });
});

// Driver publishes a ride
app.post("/api/rides", auth, role("driver"), async (req, res) => {
  try {
    const {
      origin,
      destination,
      date,
      time,
      fare,
      seats,
      vehicle,
      notes
    } = req.body || {};

    const seatCount = Number(seats);
    const fareAmount = Number(fare);

    if (
      !origin || !destination || !date || !time ||
      !Number.isInteger(seatCount) || seatCount < 1 ||
      !Number.isFinite(fareAmount) || fareAmount < 0
    ) {
      return res.status(400).json({
        error: "Please enter valid ride details"
      });
    }

    const result = await pool.query(
      `INSERT INTO rides
       (driver_id, origin, destination, travel_date, travel_time,
        fare, seats_total, seats_available, vehicle, notes)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$7,$8,$9)
       RETURNING *`,
      [
        req.user.id,
        origin.trim(),
        destination.trim(),
        date,
        time,
        fareAmount,
        seatCount,
        vehicle || "Auto",
        notes || ""
      ]
    );

    res.status(201).json({ ride: result.rows[0] });
  } catch (error) {
    console.error("Publish ride error:", error.message);
    res.status(400).json({
      error: "Could not publish ride. Check details."
    });
  }
});

// Auto-only route search. Never expose driver identity or contact details.
app.get("/api/rides", async (req, res) => {
  try {
    const from = String(req.query.from || "").trim().slice(0, 120);
    const to = String(req.query.to || "").trim().slice(0, 120);
    const date = String(req.query.date || "").trim();

    if (!from || !to) {
      return res.status(400).json({ error: "कहाँ से और कहाँ तक दोनों जगह भरें।" });
    }

    if (date && !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      return res.status(400).json({ error: "तारीख YYYY-MM-DD में सही भरें।" });
    }

    if (date) {
      const parsed = new Date(date + "T00:00:00Z");
      if (Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== date) {
        return res.status(400).json({ error: "सही यात्रा तारीख भरें।" });
      }
    }

    const result = await pool.query(
      `SELECT id, origin, destination, travel_date, travel_time,
              fare, seats_available, vehicle
       FROM rides
       WHERE seats_available > 0
         AND travel_date >= CURRENT_DATE
         AND origin ILIKE '%' || $1 || '%'
         AND destination ILIKE '%' || $2 || '%'
         AND ($3 = '' OR travel_date = $3::date)
       ORDER BY travel_date ASC, travel_time ASC
       LIMIT 100`,
      [from, to, date]
    );

    res.set("Cache-Control", "no-store");
    res.json({
      rides: result.rows,
      count: result.rowCount,
      source: "listed_auto_trips"
    });
  } catch (error) {
    console.error("Auto search error:", error.message);
    res.status(500).json({ error: "ऑटो खोजने में समस्या हुई। थोड़ी देर बाद फिर कोशिश करें।" });
  }
});

// Driver publishes or refreshes a local auto's live availability.
// Availability expires after 15 minutes unless the driver refreshes it.
app.post("/api/live-autos", auth, role("driver"), async (req, res) => {
  try {
    const origin = String(req.body?.origin || "").trim().slice(0, 120);
    const destination = String(req.body?.destination || "").trim().slice(0, 120);
    const pickupLocation = String(req.body?.pickupLocation || "").trim().slice(0, 200);
    const date = String(req.body?.date || "").trim();
    const fare = req.body?.fare === "" || req.body?.fare == null ? null : Number(req.body.fare);
    const vehicle = String(req.body?.vehicle || "Auto").trim().slice(0, 40) || "Auto";
    if (!origin || !destination || !pickupLocation || !/^\\d{4}-\\d{2}-\\d{2}$/.test(date)) {
      return res.status(400).json({ error: "रूट, मिलने की जगह और सही यात्रा तारीख भरें।" });
    }
    const parsed = new Date(date + "T00:00:00Z");
    if (Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== date) {
      return res.status(400).json({ error: "सही यात्रा तारीख भरें।" });
    }
    if (fare !== null && (!Number.isFinite(fare) || fare < 0)) {
      return res.status(400).json({ error: "किराया सही भरें या खाली छोड़ें।" });
    }
    const result = await pool.query(
      `INSERT INTO live_autos
       (driver_id, origin, destination, pickup_location, travel_date, fare, vehicle, available_until, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,NOW() + INTERVAL '15 minutes',NOW())
       RETURNING id, origin, destination, pickup_location, travel_date, fare, vehicle, available_until, updated_at`,
      [req.user.id, origin, destination, pickupLocation, date, fare, vehicle]
    );
    res.status(201).json({
      auto: result.rows[0],
      message: "आपकी उपलब्धता 15 मिनट के लिए दर्ज हुई। उपलब्ध रहने पर समय-समय पर फिर अपडेट करें।"
    });
  } catch (error) {
    console.error("Live auto publish error:", error.message);
    res.status(500).json({ error: "ऑटो की उपलब्धता दर्ज नहीं हो सकी।" });
  }
});

// Passenger searches only fresh driver-reported local auto availability.
app.get("/api/live-autos", async (req, res) => {
  try {
    const from = String(req.query.from || "").trim().slice(0, 120);
    const to = String(req.query.to || "").trim().slice(0, 120);
    const date = String(req.query.date || "").trim();
    if (!from || !to) return res.status(400).json({ error: "कहाँ से और कहाँ तक दोनों जगह भरें।" });
    if (!/^\\d{4}-\\d{2}-\\d{2}$/.test(date)) {
      return res.status(400).json({ error: "यात्रा की सही तारीख भरें।" });
    }
    const result = await pool.query(
      `SELECT id, origin, destination, pickup_location, travel_date,
              fare, vehicle, updated_at, available_until
       FROM live_autos
       WHERE available_until > NOW()
         AND travel_date = $3::date
         AND origin ILIKE '%' || $1 || '%'
         AND destination ILIKE '%' || $2 || '%'
       ORDER BY updated_at DESC
       LIMIT 100`,
      [from, to, date]
    );
    res.set("Cache-Control", "no-store");
    res.json({
      autos: result.rows,
      count: result.rowCount,
      source: "driver_live_updates",
      note: "यह जानकारी चालकों द्वारा स्वयं अपडेट की गई है; ऐप सड़क पर मौजूदगी की स्वतंत्र पुष्टि नहीं करता।"
    });
  } catch (error) {
    console.error("Live auto search error:", error.message);
    res.status(500).json({ error: "लाइव ऑटो खोजने में समस्या हुई।" });
  }
});

// LangSearch web discovery (public web information, not live driver availability)
app.get("/api/web-search", async (req, res) => {
  const apiKey = process.env.LANGSEARCH_API_KEY;
  if (!apiKey) {
    return res.status(503).json({ error: "Internet search is not configured yet. Add LANGSEARCH_API_KEY in Render Environment." });
  }

  const from = String(req.query.from || "").trim().slice(0, 120);
  const to = String(req.query.to || "").trim().slice(0, 120);
  if (!from && !to) {
    return res.status(400).json({ error: "Please enter at least From or To location." });
  }

  const query = [
    "India",
    "auto rickshaw OR e-rickshaw OR local shared auto",
    from ? "from " + from : "",
    to ? "to " + to : "",
    "auto stand contact local transport"
  ].filter(Boolean).join(" ");

  try {
    const response = await fetch("https://api.langsearch.com/v1/web-search", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + apiKey,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        query,
        count: 8,
        contents: { text: { max_characters: 1200 } }
      }),
      signal: AbortSignal.timeout(20000)
    });

    if (!response.ok) {
      console.error("LangSearch HTTP error:", response.status);
      return res.status(502).json({ error: "Internet search service returned an error. Please try again later." });
    }

    const payload = await response.json();
    if (String(payload.code) !== "200") {
      console.error("LangSearch API error:", payload.message || "Unknown error");
      return res.status(502).json({ error: "Internet search could not be completed." });
    }

    const pages = payload.data?.webPages?.value || [];
    res.json({
      query,
      results: pages.map(page => ({
        title: page.name || "Search result",
        url: page.url,
        snippet: page.snippet || page.text || "",
        date: page.datePublished || null
      })).filter(page => page.url)
    });
  } catch (error) {
    console.error("LangSearch request failed:", error.message);
    res.status(502).json({ error: "Internet search is temporarily unavailable." });
  }
});

// Passenger books a ride
app.post("/api/bookings", auth, role("passenger"), async (req, res) => {
  const rideId = Number(req.body?.rideId);
  const seats = Number(req.body?.seats || 1);

  if (
    !Number.isInteger(rideId) ||
    !Number.isInteger(seats) ||
    seats < 1
  ) {
    return res.status(400).json({
      error: "Invalid booking details"
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const result = await client.query(
      "SELECT * FROM rides WHERE id = $1 FOR UPDATE",
      [rideId]
    );

    if (!result.rowCount) {
      throw new Error("Ride not found");
    }

    const ride = result.rows[0];

    if (ride.driver_id === req.user.id) {
      throw new Error("You cannot book your own ride");
    }

    if (Number(ride.seats_available) < seats) {
      throw new Error("Not enough seats available");
    }

    const existing = await client.query(
      `SELECT id FROM bookings
       WHERE ride_id = $1 AND passenger_id = $2`,
      [rideId, req.user.id]
    );

    if (existing.rowCount) {
      throw new Error("You have already booked this ride");
    }

    const booking = await client.query(
      `INSERT INTO bookings (ride_id, passenger_id, seats)
       VALUES ($1, $2, $3)
       RETURNING *`,
      [rideId, req.user.id, seats]
    );

    await client.query(
      `UPDATE rides
       SET seats_available = seats_available - $1
       WHERE id = $2`,
      [seats, rideId]
    );

    await client.query("COMMIT");

    res.status(201).json({
      booking: booking.rows[0],
      message: "Booking request sent to driver"
    });
  } catch (error) {
    await client.query("ROLLBACK");

    res.status(400).json({
      error: error.message || "Booking failed"
    });
  } finally {
    client.release();
  }
});

// My bookings
app.get("/api/bookings/mine", auth, async (req, res) => {
  try {
    const isDriver = req.user.role === "driver";

    const query = isDriver
      ? `SELECT b.*, r.origin, r.destination,
                r.travel_date, r.travel_time, r.fare,
                u.name AS passenger_name,
                u.phone AS passenger_phone
         FROM bookings b
         JOIN rides r ON r.id = b.ride_id
         JOIN users u ON u.id = b.passenger_id
         WHERE r.driver_id = $1
         ORDER BY b.created_at DESC`
      : `SELECT b.*, r.origin, r.destination,
                r.travel_date, r.travel_time, r.fare,
                u.name AS driver_name,
                u.phone AS driver_phone
         FROM bookings b
         JOIN rides r ON r.id = b.ride_id
         JOIN users u ON u.id = r.driver_id
         WHERE b.passenger_id = $1
         ORDER BY b.created_at DESC`;

    const result = await pool.query(query, [req.user.id]);

    res.json({ bookings: result.rows });
  } catch (error) {
    console.error("Load bookings error:", error.message);
    res.status(500).json({ error: "Could not load bookings" });
  }
});

// Driver updates booking status
app.patch("/api/bookings/:id", auth, role("driver"), async (req, res) => {
  const status = req.body?.status;

  if (!["accepted", "rejected", "completed"].includes(status)) {
    return res.status(400).json({ error: "Invalid status" });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const result = await client.query(
      `SELECT b.*, r.driver_id
       FROM bookings b
       JOIN rides r ON r.id = b.ride_id
       WHERE b.id = $1
       FOR UPDATE OF b, r`,
      [req.params.id]
    );

    if (
      !result.rowCount ||
      result.rows[0].driver_id !== req.user.id
    ) {
      throw new Error("Booking not found");
    }

    const booking = result.rows[0];

    if (
      booking.status !== "pending" &&
      !(booking.status === "accepted" && status === "completed")
    ) {
      throw new Error("This booking cannot be changed");
    }

    await client.query(
      "UPDATE bookings SET status = $1 WHERE id = $2",
      [status, req.params.id]
    );

    if (status === "rejected") {
      await client.query(
        `UPDATE rides
         SET seats_available =
           LEAST(seats_total, seats_available + $1)
         WHERE id = $2`,
        [booking.seats, booking.ride_id]
      );
    }

    await client.query("COMMIT");

    res.json({ ok: true });
  } catch (error) {
    await client.query("ROLLBACK");

    res.status(400).json({ error: error.message });
  } finally {
    client.release();
  }
});

// Admin summary
app.get("/api/admin/summary", auth, role("admin"), async (req, res) => {
  try {
    const [users, rides, bookings] = await Promise.all([
      pool.query(
        "SELECT role, COUNT(*)::int AS count FROM users GROUP BY role"
      ),
      pool.query(
        "SELECT COUNT(*)::int AS count FROM rides"
      ),
      pool.query(
        "SELECT status, COUNT(*)::int AS count FROM bookings GROUP BY status"
      )
    ]);

    res.json({
      users: users.rows,
      rides: rides.rows[0].count,
      bookings: bookings.rows
    });
  } catch (error) {
    console.error("Admin summary error:", error.message);
    res.status(500).json({ error: "Could not load admin summary" });
  }
});

// Frontend
app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

const port = process.env.PORT || 3000;

initDb()
  .then(() => {
    app.listen(port, () => {
      console.log("Apni Sawari running on port", port);
    });
  })
  .catch((error) => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });
