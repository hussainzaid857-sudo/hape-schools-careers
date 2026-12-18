require("dotenv").config();
const supabase = require("./supabase");
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = process.env.PORT || 3000;
const DATA = path.join(__dirname, "data");
const UPLOADS = path.join(__dirname, "uploads");
fs.mkdirSync(DATA, { recursive: true });
fs.mkdirSync(UPLOADS, { recursive: true });

if (!process.env.SESSION_SECRET || !process.env.ADMIN_PASSWORD) {
  console.error("Set SESSION_SECRET and ADMIN_PASSWORD in .env before starting.");
  process.exit(1);
}

const db = new Database(path.join(DATA, "hape-schools.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'candidate', created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS jobs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, location TEXT NOT NULL,
 department TEXT DEFAULT '', employment_type TEXT DEFAULT 'Full-time',
 qualification TEXT NOT NULL, experience TEXT DEFAULT '', description TEXT NOT NULL,
 deadline TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS applications (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, job_id INTEGER NOT NULL,
 phone TEXT NOT NULL, education TEXT NOT NULL, experience TEXT DEFAULT '', cover_letter TEXT DEFAULT '',
 cv_filename TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Submitted',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(user_id, job_id),
 FOREIGN KEY(user_id) REFERENCES users(id), FOREIGN KEY(job_id) REFERENCES jobs(id)
);
`);
const adminEmail = (process.env.ADMIN_EMAIL || "hr@hapeschools.org").toLowerCase();
const existingAdmin = db.prepare("SELECT id FROM users WHERE email=?").get(adminEmail);
if (!existingAdmin) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'admin')")
    .run(process.env.ADMIN_NAME || "Hape Schools HR", adminEmail, hash);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: DATA }),
  secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 8 * 60 * 60 * 1000 }
}));
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const upload = multer({
  storage: multer.diskStorage({
    destination: (_, __, cb) => cb(null, UPLOADS),
    filename: (req, file, cb) => cb(null, `${Date.now()}-${req.session.user.id}-${Math.random().toString(36).slice(2)}${path.extname(file.originalname).toLowerCase()}`)
  }),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, [".pdf", ".doc", ".docx"].includes(ext));
  }
});

function esc(s="") { return String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function page(title, body, user=null) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)} | Hape Schools</title><link rel="stylesheet" href="/style.css"></head><body>
  <header><a class="brand" href="/"><span class="mark">✦</span><span><b>Hape Schools</b><small>LEARN · GROW · EXCEL</small></span></a><nav><a href="/">Home</a><a href="/jobs">Careers</a>${user ? `<a href="/dashboard">Dashboard</a>${user.role==="admin" ? '<a href="/admin">HR Admin</a>' : ''}<form class="inline" method="post" action="/logout"><button class="link">Logout</button></form>` : '<a href="/login">Login</a><a class="navbtn" href="/register">Register</a>'}</nav></header>
  <main>${body}</main><footer>© ${new Date().getFullYear()} Hape Schools · Careers & Opportunities</footer></body></html>`;
}
function current(req) { return req.session.user || null; }
function requireAuth(req,res,next) { if (!current(req)) return res.redirect("/login"); next(); }
function requireAdmin(req,res,next) { if (!current(req) || current(req).role!=="admin") return res.status(403).send(page("Access denied",'<section class="panel"><h1>Access denied</h1><p>HR administrator access is required.</p></section>',current(req))); next(); }
function flash(req) { const m=req.session.message; delete req.session.message; return m ? `<p class="notice">${esc(m)}</p>` : ""; }

app.get("/", (req,res) => {
 const jobs=db.prepare("SELECT * FROM jobs WHERE active=1 AND deadline>=date('now') ORDER BY id DESC LIMIT 3").all();
 const cards=jobs.map(j=>`<article class="job"><span class="tag">${esc(j.employment_type)}</span><h3>${esc(j.title)}</h3><p>📍 ${esc(j.location)} · ${esc(j.department)}</p><p>${esc(j.qualification)}</p><a href="/jobs/${j.id}">View vacancy →</a></article>`).join("") || '<p class="muted">New opportunities will be posted here soon.</p>';
 res.send(page("Home",`${flash(req)}<section class="hero"><p class="eyebrow">CAREERS & OPPORTUNITIES</p><h1>Build a brighter future<br><em>through education.</em></h1><p>Join Hape Schools and help learners discover their potential.</p><a class="button yellow" href="/jobs">Explore current jobs →</a></section><section><div class="sectionhead"><div><p class="eyebrow">OPPORTUNITIES</p><h2>Latest vacancies</h2></div><a href="/jobs">View all jobs →</a></div><div class="grid">${cards}</div></section><section class="strip"><h2>Ready to make a difference?</h2><p>Create your candidate account and apply online.</p><a class="button" href="/register">Create an account</a></section>`,current(req)));
});
app.get("/jobs", (req,res) => {
 const jobs=db.prepare("SELECT * FROM jobs WHERE active=1 AND deadline>=date('now') ORDER BY id DESC").all();
 const cards=jobs.map(j=>`<article class="job"><span class="tag">${esc(j.employment_type)}</span><h3>${esc(j.title)}</h3><p>📍 ${esc(j.location)} · ${esc(j.department)}</p><p><b>Qualification:</b> ${esc(j.qualification)}</p><p><b>Experience:</b> ${esc(j.experience||"Not specified")}</p><p><b>Last date:</b> ${esc(j.deadline)}</p><a class="button small" href="/jobs/${j.id}">Details & Apply</a></article>`).join("") || '<p>No open vacancies at the moment.</p>';
 res.send(page("Careers",`<section class="pagehead"><p class="eyebrow">CAREERS</p><h1>Find your opportunity</h1><p>Explore current vacancies at Hape Schools.</p></section><div class="grid">${cards}</div>`,current(req)));
});
app.get("/jobs/:id", (req,res) => {
 const j=db.prepare("SELECT * FROM jobs WHERE id=? AND active=1").get(req.params.id);
 if(!j) return res.status(404).send(page("Not found","<h1>Vacancy not found</h1>",current(req)));
 res.send(page(j.title,`<section class="panel"><span class="tag">${esc(j.employment_type)}</span><h1>${esc(j.title)}</h1><p>📍 ${esc(j.location)} · ${esc(j.department)}</p><p><b>Qualification:</b> ${esc(j.qualification)}</p><p><b>Experience:</b> ${esc(j.experience||"Not specified")}</p><p><b>Deadline:</b> ${esc(j.deadline)}</p><hr><h3>Job description</h3><p class="pre">${esc(j.description)}</p><a class="button yellow" href="${current(req)?`/apply/${j.id}`:"/login"}">Apply online</a></section>`,current(req)));
});
app.get("/register",(req,res)=>res.send(page("Register",`${flash(req)}<section class="formbox"><h1>Create candidate account</h1><form method="post" action="/register"><label>Full name<input name="name" required maxlength="100"></label><label>Email address<input name="email" type="email" required></label><label>Password<input name="password" type="password" minlength="10" required></label><button class="button yellow">Register</button></form><p>Already registered? <a href="/login">Login</a></p></section>`,current(req)));
app.post("/register",(req,res)=>{
 const {name,email,password}=req.body; if(!name||!email||!password||password.length<10) {req.session.message="Enter valid details and a password of at least 10 characters.";return res.redirect("/register");}
 try { const hash=bcrypt.hashSync(password,12); const info=db.prepare("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)").run(name.trim(),email.trim().toLowerCase(),hash); req.session.user={id:info.lastInsertRowid,name:name.trim(),email:email.trim().toLowerCase(),role:"candidate"};res.redirect("/dashboard");}
 catch(e){req.session.message="That email may already be registered.";res.redirect("/register");}
});
app.get("/login",(req,res)=>res.send(page("Login",`${flash(req)}<section class="formbox"><h1>Candidate / HR login</h1><form method="post" action="/login"><label>Email<input name="email" type="email" required></label><label>Password<input name="password" type="password" required></label><button class="button yellow">Login</button></form><p>New candidate? <a href="/register">Register here</a></p></section>`,current(req)));
app.post("/login",loginLimiter,(req,res)=>{
 const u=db.prepare("SELECT * FROM users WHERE email=?").get((req.body.email||"").trim().toLowerCase());
 if(!u||!bcrypt.compareSync(req.body.password||"",u.password_hash)){req.session.message="Email or password is incorrect.";return res.redirect("/login");}
 req.session.regenerate(err=>{if(err)return res.status(500).send("Could not start session.");req.session.user={id:u.id,name:u.name,email:u.email,role:u.role};res.redirect(u.role==="admin"?"/admin":"/dashboard");});
});
app.post("/logout",(req,res)=>req.session.destroy(()=>res.redirect("/")));
app.get("/dashboard",requireAuth,(req,res)=>{
 const apps=db.prepare("SELECT a.*,j.title,j.location,j.deadline FROM applications a JOIN jobs j ON j.id=a.job_id WHERE a.user_id=? ORDER BY a.id DESC").all(req.session.user.id);
 const rows=apps.map(a=>`<tr><td>${esc(a.title)}</td><td>${esc(a.location)}</td><td><span class="tag">${esc(a.status)}</span></td><td>${esc(a.created_at)}</td></tr>`).join("") || '<tr><td colspan="4">You have not submitted any applications yet.</td></tr>';
 res.send(page("Dashboard",`<section class="pagehead"><p class="eyebrow">CANDIDATE DASHBOARD</p><h1>Welcome, ${esc(req.session.user.name)}</h1><p>Track your job applications below.</p><a class="button yellow" href="/jobs">Browse jobs</a></section><section class="panel"><h2>My applications</h2><div class="tablewrap"><table><tr><th>Position</th><th>Location</th><th>Status</th><th>Submitted</th></tr>${rows}</table></div></section>`,current(req)));
});
app.get("/apply/:id",requireAuth,(req,res)=>{
 const j=db.prepare("SELECT * FROM jobs WHERE id=? AND active=1").get(req.params.id); if(!j)return res.redirect("/jobs");
 res.send(page("Apply",`${flash(req)}<section class="formbox wide"><p class="eyebrow">JOB APPLICATION</p><h1>${esc(j.title)}</h1><form method="post" enctype="multipart/form-data" action="/apply/${j.id}"><label>Full name<input value="${esc(req.session.user.name)}" disabled></label><label>Phone number<input name="phone" required></label><label>Highest education / qualification<input name="education" required></label><label>Relevant experience<textarea name="experience" rows="3"></textarea></label><label>Cover letter<textarea name="cover_letter" rows="4"></textarea></label><label>Upload CV (PDF, DOC, DOCX; max 5 MB)<input type="file" name="cv" accept=".pdf,.doc,.docx" required></label><button class="button yellow">Submit application</button></form></section>`,current(req)));
});
app.post("/apply/:id",requireAuth,(req,res)=>{
 upload.single("cv")(req,res,err=>{
  if(err||!req.file){req.session.message="Upload a PDF, DOC or DOCX CV smaller than 5 MB.";return res.redirect(`/apply/${req.params.id}`);}
  try{
   db.prepare("INSERT INTO applications(user_id,job_id,phone,education,experience,cover_letter,cv_filename) VALUES(?,?,?,?,?,?,?)")
    .run(req.session.user.id,req.params.id,req.body.phone,req.body.education,req.body.experience||"",req.body.cover_letter||"",req.file.filename);
   req.session.message="Your application has been submitted successfully.";res.redirect("/dashboard");
  }catch(e){fs.unlinkSync(req.file.path);req.session.message="You may already have applied for this job, or the vacancy is no longer available.";res.redirect("/dashboard");}
 });
});
app.get("/admin",requireAdmin,(req,res)=>{
 const jobs=db.prepare("SELECT * FROM jobs ORDER BY id DESC").all();
 const apps=db.prepare("SELECT a.*,u.name,u.email,j.title FROM applications a JOIN users u ON u.id=a.user_id JOIN jobs j ON j.id=a.job_id ORDER BY a.id DESC").all();
 const jobRows=jobs.map(j=>`<tr><td>${esc(j.title)}</td><td>${esc(j.location)}</td><td>${esc(j.deadline)}</td><td>${j.active?"Active":"Closed"}</td><td><form method="post" action="/admin/jobs/${j.id}/toggle"><button class="button small">${j.active?"Close":"Reopen"}</button></form></td></tr>`).join("");
 const appRows=apps.map(a=>`<tr><td>${esc(a.name)}<small>${esc(a.email)}</small></td><td>${esc(a.title)}</td><td><a href="/admin/cv/${a.id}">Download CV</a></td><td><form method="post" action="/admin/applications/${a.id}/status"><select name="status"><option ${a.status==="Submitted"?"selected":""}>Submitted</option><option ${a.status==="Under Review"?"selected":""}>Under Review</option><option ${a.status==="Shortlisted"?"selected":""}>Shortlisted</option><option ${a.status==="Interview"?"selected":""}>Interview</option><option ${a.status==="Rejected"?"selected":""}>Rejected</option><option ${a.status==="Selected"?"selected":""}>Selected</option></select><button class="button small">Update</button></form></td></tr>`).join("") || '<tr><td colspan="4">No applications yet.</td></tr>';
 const form=`<section class="panel"><h2>Publish a vacancy</h2><form class="adminform" method="post" action="/admin/jobs"><label>Job title<input name="title" required></label><label>Location<input name="location" required></label><label>Department<input name="department"></label><label>Employment type<select name="employment_type"><option>Full-time</option><option>Part-time</option><option>Contract</option><option>Temporary</option></select></label><label>Qualification<input name="qualification" required></label><label>Experience<input name="experience"></label><label>Application deadline<input type="date" name="deadline" required></label><label class="full">Job description<textarea name="description" rows="4" required></textarea></label><button class="button yellow">Publish job</button></form></section>`;
 res.send(page("HR Admin",`${flash(req)}<section class="pagehead"><p class="eyebrow">HR CONTROL PANEL</p><h1>Admin dashboard</h1><p>Manage vacancies and review candidate applications.</p></section>${form}<section class="panel"><h2>Vacancies</h2><div class="tablewrap"><table><tr><th>Position</th><th>Location</th><th>Deadline</th><th>Status</th><th>Action</th></tr>${jobRows}</table></div></section><section class="panel"><h2>Candidate applications</h2><div class="tablewrap"><table><tr><th>Candidate</th><th>Position</th><th>CV</th><th>Application status</th></tr>${appRows}</table></div></section>`,current(req)));
});
app.post("/admin/jobs",requireAdmin,(req,res)=>{
 const {title,location,department,employment_type,qualification,experience,deadline,description}=req.body;
 if(!title||!location||!qualification||!deadline||!description){req.session.message="Please complete all required job fields.";return res.redirect("/admin");}
 db.prepare("INSERT INTO jobs(title,location,department,employment_type,qualification,experience,deadline,description) VALUES(?,?,?,?,?,?,?,?)").run(title,location,department||"",employment_type||"Full-time",qualification,experience||"",deadline,description);
 req.session.message="Vacancy published.";res.redirect("/admin");
});
app.post("/admin/jobs/:id/toggle",requireAdmin,(req,res)=>{db.prepare("UPDATE jobs SET active=1-active WHERE id=?").run(req.params.id);res.redirect("/admin");});
app.post("/admin/applications/:id/status",requireAdmin,(req,res)=>{
 const allowed=["Submitted","Under Review","Shortlisted","Interview","Rejected","Selected"];
 if(allowed.includes(req.body.status))db.prepare("UPDATE applications SET status=? WHERE id=?").run(req.body.status,req.params.id);
 res.redirect("/admin");
});
app.get("/admin/cv/:id",requireAdmin,(req,res)=>{
 const a=db.prepare("SELECT cv_filename FROM applications WHERE id=?").get(req.params.id); if(!a)return res.sendStatus(404);
 const f=path.join(UPLOADS,a.cv_filename); if(!fs.existsSync(f))return res.sendStatus(404);
 res.download(f,"candidate-cv"+path.extname(f));
});
app.use((err,req,res,next)=>{console.error(err);res.status(500).send(page("Error","<section class='panel'><h1>Something went wrong</h1><p>Please try again.</p></section>",current(req)));});
app.listen(PORT,()=>console.log(`Hape Schools portal running on port ${PORT}`));
