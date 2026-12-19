require("dotenv").config();

const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const crypto = require("crypto");
const { createClient } = require("@supabase/supabase-js");

const app = express();
const PORT = process.env.PORT || 3000;

if (!process.env.SUPABASE_URL ||
    !process.env.SUPABASE_SECRET_KEY ||
    !process.env.SESSION_SECRET ||
    !process.env.ADMIN_PASSWORD) {
  throw new Error("Missing required environment variables");
}

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SECRET_KEY
);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 8 * 60 * 60 * 1000
  }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    cb(null, [".pdf", ".doc", ".docx"].includes(
      path.extname(file.originalname).toLowerCase()
    ));
  }
});

function esc(s = "") {
  return String(s).replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;",
    '"': "&quot;", "'": "&#39;"
  }[c]));
}

function page(title, body, user = null) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} | Hape Schools</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<header>
<a class="brand" href="/"><b>✦ Hape Schools</b></a>
<nav>
<a href="/">Home</a>
<a href="/jobs">Careers</a>
${user ? `
<a href="/dashboard">Dashboard</a>
${user.role === "admin" ? '<a href="/admin">HR Admin</a>' : ""}
<form class="inline" method="post" action="/logout">
<button class="link">Logout</button>
</form>` : `
<a href="/login">Login</a>
<a class="navbtn" href="/register">Register</a>`}
</nav>
</header>
<main>${body}</main>
<footer>© ${new Date().getFullYear()} Hape Schools · Careers & Opportunities</footer>
</body></html>`;
}

function current(req) {
  return req.session.user || null;
}

function requireAuth(req, res, next) {
  if (!current(req)) return res.redirect("/login");
  next();
}

function requireAdmin(req, res, next) {
  if (!current(req) || current(req).role !== "admin") {
    return res.status(403).send(page("Access denied",
      "<h1>HR administrator access required</h1>", current(req)));
  }
  next();
}

function flash(req) {
  const message = req.session.message;
  delete req.session.message;
  return message ? `<p class="notice">${esc(message)}</p>` : "";
}

async function initializeAdmin() {
  const email = (process.env.ADMIN_EMAIL || "hr@hapeschools.org").toLowerCase();

  const { data, error } = await supabase
    .from("users")
    .select("id")
    .eq("email", email)
    .maybeSingle();

  if (error) throw error;

  if (!data) {
    const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);

    const { error: insertError } = await supabase
      .from("users")
      .insert({
        name: process.env.ADMIN_NAME || "Hape Schools HR",
        email,
        password_hash: hash,
        role: "admin"
      });

    if (insertError) throw insertError;
  }
}

app.get("/", async (req, res) => {
  const { data, error } = await supabase
    .from("jobs")
    .select("*")
    .eq("active", true)
    .gte("deadline", new Date().toISOString().slice(0, 10))
    .order("id", { ascending: false })
    .limit(3);
    if (error) throw error;
const jobs = data || [];

  const cards = jobs.map(j => `
  <article class="job">
  <span class="tag">${esc(j.employment_type)}</span>
  <h3>${esc(j.title)}</h3>
  <p>📍 ${esc(j.location)} · ${esc(j.department)}</p>
  <p>${esc(j.qualification)}</p>
  <a href="/jobs/${j.id}">View vacancy →</a>
  </article>`).join("") ||
  "<p>New opportunities will be posted soon.</p>";

  res.send(page("Home", `
  <section class="hero">
  <p class="eyebrow">CAREERS & OPPORTUNITIES</p>
  <h1>Build a brighter future<br><em>through education.</em></h1>
  <p>Join Hape Schools and help learners discover their potential.</p>
  <a class="button yellow" href="/jobs">Explore current jobs →</a>
  </section>
  <section>
  <h2>Latest vacancies</h2>
  <div class="grid">${cards}</div>
  </section>
  <section class="strip">
  <h2>Ready to make a difference?</h2>
  <a class="button" href="/register">Create an account</a>
  </section>`, current(req)));
});

app.get("/jobs", async (req, res) => {
  const { data: jobs = [], error } = await supabase
    .from("jobs")
    .select("*")
    .eq("active", true)
    .gte("deadline", new Date().toISOString().slice(0, 10))
    .order("id", { ascending: false });

  if (error) throw error;

  const cards = jobs.map(j => `
  <article class="job">
  <span class="tag">${esc(j.employment_type)}</span>
  <h3>${esc(j.title)}</h3>
  <p>📍 ${esc(j.location)} · ${esc(j.department)}</p>
  <p><b>Qualification:</b> ${esc(j.qualification)}</p>
  <p><b>Experience:</b> ${esc(j.experience || "Not specified")}</p>
  <p><b>Last date:</b> ${esc(j.deadline)}</p>
  <a class="button small" href="/jobs/${j.id}">Details & Apply</a>
  </article>`).join("") || "<p>No open vacancies.</p>";

  res.send(page("Careers", `<h1>Find your opportunity</h1>
  <div class="grid">${cards}</div>`, current(req)));
});

app.get("/jobs/:id", async (req, res) => {
  const { data: j, error } = await supabase
    .from("jobs")
    .select("*")
    .eq("id", req.params.id)
    .eq("active", true)
    .maybeSingle();

  if (error) throw error;
  if (!j) return res.status(404).send(page("Not found", "<h1>Vacancy not found</h1>"));

  res.send(page(j.title, `
  <section class="panel">
  <h1>${esc(j.title)}</h1>
  <p>📍 ${esc(j.location)} · ${esc(j.department)}</p>
  <p><b>Qualification:</b> ${esc(j.qualification)}</p>
  <p><b>Experience:</b> ${esc(j.experience || "Not specified")}</p>
  <p><b>Deadline:</b> ${esc(j.deadline)}</p>
  <hr>
  <h3>Job description</h3>
  <p class="pre">${esc(j.description)}</p>
  <a class="button yellow" href="${current(req) ? `/apply/${j.id}` : "/login"}">Apply online</a>
  </section>`, current(req)));
});

app.get("/register", (req, res) => {
  res.send(page("Register", `
  <section class="formbox">
  <h1>Create candidate account</h1>
  <form method="post" action="/register">
  <label>Full name<input name="name" required maxlength="100"></label>
  <label>Email<input name="email" type="email" required></label>
  <label>Password<input name="password" type="password" minlength="10" required></label>
  <button class="button yellow">Register</button>
  </form>
  <p>Already registered? <a href="/login">Login</a></p>
  </section>`, current(req)));
});

app.post("/register", async (req, res) => {
  const { name, email, password } = req.body;

  if (!name || !email || !password || password.length < 10) {
    return res.status(400).send("Enter valid details. Password must have 10 characters.");
  }

  const normalizedEmail = email.trim().toLowerCase();
  const hash = await bcrypt.hash(password, 12);

  const { data, error } = await supabase
    .from("users")
    .insert({
      name: name.trim(),
      email: normalizedEmail,
      password_hash: hash,
      role: "candidate"
    })
    .select("id,name,email,role")
    .single();

  if (error) {
    return res.status(400).send("Registration failed. Email may already exist.");
  }

  req.session.regenerate(err => {
    if (err) return res.status(500).send("Session error");
    req.session.user = data;
    res.redirect("/dashboard");
  });
});

app.get("/login", (req, res) => {
  res.send(page("Login", `
  <section class="formbox">
  <h1>Candidate / HR login</h1>
  <form method="post" action="/login">
  <label>Email<input name="email" type="email" required></label>
  <label>Password<input name="password" type="password" required></label>
  <button class="button yellow">Login</button>
  </form>
  <p>New candidate? <a href="/register">Register here</a></p>
  </section>`, current(req)));
});

app.post("/login", loginLimiter, async (req, res) => {
  const email = (req.body.email || "").trim().toLowerCase();

  const { data: u, error } = await supabase
    .from("users")
    .select("*")
    .eq("email", email)
    .maybeSingle();

  if (error || !u || !(await bcrypt.compare(req.body.password || "", u.password_hash))) {
    return res.status(401).send("Email or password is incorrect.");
  }

  req.session.regenerate(err => {
    if (err) return res.status(500).send("Session error");
    req.session.user = {
      id: u.id,
      name: u.name,
      email: u.email,
      role: u.role
    };
    res.redirect(u.role === "admin" ? "/admin" : "/dashboard");
  });
});

app.post("/logout", (req, res) => {
  req.session.destroy(() => res.redirect("/"));
});

app.get("/dashboard", requireAuth, async (req, res) => {
  const { data: apps = [], error } = await supabase
    .from("applications")
    .select("*,jobs(title,location,deadline)")
    .eq("user_id", req.session.user.id)
    .order("id", { ascending: false });

  if (error) throw error;

  const rows = apps.map(a => `
  <tr>
  <td>${esc(a.jobs?.title)}</td>
  <td>${esc(a.jobs?.location)}</td>
  <td>${esc(a.status)}</td>
  <td>${esc(a.created_at)}</td>
  </tr>`).join("") ||
  '<tr><td colspan="4">No applications yet.</td></tr>';

  res.send(page("Dashboard", `
  <section class="pagehead">
  <h1>Welcome, ${esc(req.session.user.name)}</h1>
  <a class="button yellow" href="/jobs">Browse jobs</a>
  </section>
  <section class="panel">
  <h2>My applications</h2>
  <div class="tablewrap">
  <table>
  <tr><th>Position</th><th>Location</th><th>Status</th><th>Submitted</th></tr>
  ${rows}
  </table>
  </div>
  </section>`, current(req)));
});

app.get("/apply/:id", requireAuth, async (req, res) => {
  const { data: j } = await supabase
    .from("jobs")
    .select("*")
    .eq("id", req.params.id)
    .eq("active", true)
    .maybeSingle();

  if (!j) return res.redirect("/jobs");

  res.send(page("Apply", `
  <section class="formbox wide">
  <h1>${esc(j.title)}</h1>
  <form method="post" enctype="multipart/form-data" action="/apply/${j.id}">
  <label>Full name<input value="${esc(req.session.user.name)}" disabled></label>
  <label>Phone<input name="phone" required></label>
  <label>Education<input name="education" required></label>
  <label>Experience<textarea name="experience"></textarea></label>
  <label>Cover letter<textarea name="cover_letter"></textarea></label>
  <label>Upload CV (PDF, DOC, DOCX; max 5 MB)
  <input type="file" name="cv" accept=".pdf,.doc,.docx" required></label>
  <button class="button yellow">Submit application</button>
  </form>
  </section>`, current(req)));
});

app.post("/apply/:id", requireAuth, (req, res) => {
  upload.single("cv")(req, res, async err => {
    try {
      if (err || !req.file) return res.status(400).send("Invalid CV file. Maximum size is 5 MB.");

      const { data: job } = await supabase
        .from("jobs")
        .select("id")
        .eq("id", req.params.id)
        .eq("active", true)
        .maybeSingle();

      if (!job) return res.status(404).send("Vacancy not found.");

      const ext = path.extname(req.file.originalname).toLowerCase();
      const filename = `${req.session.user.id}/${crypto.randomUUID()}${ext}`;

      const { error: storageError } = await supabase.storage
        .from("candidate-cvs")
        .upload(filename, req.file.buffer, {
          contentType: req.file.mimetype,
          upsert: false
        });

      if (storageError) throw storageError;

      const { error } = await supabase
        .from("applications")
        .insert({
          user_id: req.session.user.id,
          job_id: req.params.id,
          phone: req.body.phone,
          education: req.body.education,
          experience: req.body.experience || "",
          cover_letter: req.body.cover_letter || "",
          cv_filename: filename
        });

      if (error) {
        await supabase.storage.from("candidate-cvs").remove([filename]);
        throw error;
      }

      res.redirect("/dashboard");
    } catch (e) {
      console.error(e);
      res.status(400).send("Application failed. You may already have applied.");
    }
  });
});

app.get("/admin", requireAdmin, async (req, res) => {
  const { data: jobs = [] } = await supabase
    .from("jobs").select("*").order("id", { ascending: false });

  const { data: apps = [] } = await supabase
    .from("applications")
    .select("*,users(name,email),jobs(title)")
    .order("id", { ascending: false });

  const jobRows = jobs.map(j => `
  <tr>
  <td>${esc(j.title)}</td><td>${esc(j.location)}</td>
  <td>${esc(j.deadline)}</td><td>${j.active ? "Active" : "Closed"}</td>
  <td><form method="post" action="/admin/jobs/${j.id}/toggle">
  <button class="button small">${j.active ? "Close" : "Reopen"}</button>
  </form></td></tr>`).join("");

  const appRows = apps.map(a => `
  <tr>
  <td>${esc(a.users?.name)}<small>${esc(a.users?.email)}</small></td>
  <td>${esc(a.jobs?.title)}</td>
  <td><a href="/admin/cv/${a.id}">Download CV</a></td>
  <td>
  <form method="post" action="/admin/applications/${a.id}/status">
  <select name="status">
  ${["Submitted","Under Review","Shortlisted","Interview","Rejected","Selected"].map(s =>
    `<option ${a.status === s ? "selected" : ""}>${s}</option>`).join("")}
  </select>
  <button class="button small">Update</button>
  </form>
  </td></tr>`).join("") || '<tr><td colspan="4">No applications yet.</td></tr>';

  const form = `
  <section class="panel">
  <h2>Publish a vacancy</h2>
  <form class="adminform" method="post" action="/admin/jobs">
  <label>Job title<input name="title" required></label>
  <label>Location<input name="location" required></label>
  <label>Department<input name="department"></label>
  <label>Employment type<select name="employment_type">
  <option>Full-time</option><option>Part-time</option>
  <option>Contract</option><option>Temporary</option>
  </select></label>
  <label>Qualification<input name="qualification" required></label>
  <label>Experience<input name="experience"></label>
  <label>Deadline<input type="date" name="deadline" required></label>
  <label class="full">Description<textarea name="description" required></textarea></label>
  <button class="button yellow">Publish job</button>
  </form>
  </section>`;

  res.send(page("HR Admin", `
  <h1>Admin dashboard</h1>
  ${form}
  <section class="panel"><h2>Vacancies</h2>
  <div class="tablewrap"><table>
  <tr><th>Position</th><th>Location</th><th>Deadline</th><th>Status</th><th>Action</th></tr>
  ${jobRows}</table></div></section>
  <section class="panel"><h2>Candidate applications</h2>
  <div class="tablewrap"><table>
  <tr><th>Candidate</th><th>Position</th><th>CV</th><th>Status</th></tr>
  ${appRows}</table></div></section>`, current(req)));
});

app.post("/admin/jobs", requireAdmin, async (req, res) => {
  const b = req.body;

  const { error } = await supabase.from("jobs").insert({
    title: b.title,
    location: b.location,
    department: b.department || "",
    employment_type: b.employment_type || "Full-time",
    qualification: b.qualification,
    experience: b.experience || "",
    deadline: b.deadline,
    description: b.description
  });

  if (error) throw error;
  res.redirect("/admin");
});

app.post("/admin/jobs/:id/toggle", requireAdmin, async (req, res) => {
  const { data: j, error } = await supabase
    .from("jobs").select("active").eq("id", req.params.id).single();

  if (error) throw error;

  const { error: updateError } = await supabase
    .from("jobs").update({ active: !j.active }).eq("id", req.params.id);

  if (updateError) throw updateError;
  res.redirect("/admin");
});

app.post("/admin/applications/:id/status", requireAdmin, async (req, res) => {
  const allowed = ["Submitted","Under Review","Shortlisted","Interview","Rejected","Selected"];

  if (allowed.includes(req.body.status)) {
    const { error } = await supabase
      .from("applications")
      .update({ status: req.body.status })
      .eq("id", req.params.id);

    if (error) throw error;
  }

  res.redirect("/admin");
});

app.get("/admin/cv/:id", requireAdmin, async (req, res) => {
  const { data: a, error } = await supabase
    .from("applications")
    .select("cv_filename")
    .eq("id", req.params.id)
    .single();

  if (error || !a) return res.sendStatus(404);

  const { data, error: urlError } = await supabase.storage
    .from("candidate-cvs")
    .createSignedUrl(a.cv_filename, 60);

  if (urlError || !data?.signedUrl) return res.sendStatus(404);

  res.redirect(data.signedUrl);
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send(page("Error",
    "<section class='panel'><h1>Something went wrong</h1><p>Please try again.</p></section>",
    current(req)));
});

if (process.env.VERCEL !== "1") {
  initializeAdmin()
    .then(() => app.listen(PORT, () => console.log(`Hape Schools running on ${PORT}`)))
    .catch(err => {
      console.error("Startup failed:", err);
      process.exit(1);
    });
}

module.exports = app;
