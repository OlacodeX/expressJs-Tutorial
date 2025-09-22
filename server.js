import dotenv from "dotenv";
import express from "express";
import bcrypt from "bcrypt";
import { marked } from "marked";
import cookieParser from "cookie-parser";
import jwt from "jsonwebtoken";
import Database from "better-sqlite3";
import sanitizeHTML from "sanitize-html";

dotenv.config();

const db = new Database("main.db");

// this makes the db fast
db.pragma("journal_mode = WAL");

// set db up
const createTables = db.transaction(() => {
  db.prepare(
    `
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username STRING NOT NULL UNIQUE,
      password STRING NOT NULL, 
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    `
  ).run();

  db.prepare(
    `
    CREATE TABLE IF NOT EXISTS posts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title STRING NOT NULL,
      body STRING NOT NULL, 
      author_id INTEGER, 
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (author_id) REFERENCES users (id)
    )
    `
  ).run();
});

createTables();

const app = express();

// register the view engine for the frontend
app.set("view engine", "ejs");

// set up express to make submitted data accessible
app.use(express.urlencoded({ extended: false }));

// Make a folder accessible to the app. In this case, public folder
app.use(express.static("public"));

// ask express to use cookie parser
app.use(cookieParser());

// set a middleware
app.use((request, response, next) => {
  // handle markdown
  response.locals.filterUserHTML = function (content) {
    return sanitizeHTML(marked.parse(content), {
      allowedTags: [
        "p",
        "br",
        "ul",
        "li",
        "ol",
        "strong",
        "bold",
        "i",
        "em",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
      ],
      allowedAttributes: {},
    });
  };
  //  Instantiate errors for all views
  response.locals.errors = [];

  // get and decode incoming cookie
  try {
    const decodedCookie = jwt.verify(
      request.cookies.userCookie,
      process.env.JWTSECRET
    );
    // make the cookie data accessible to the server.
    request.user = decodedCookie;
  } catch (error) {
    request.user = false;
  }

  // this makes the cookie data accessible to the view files
  response.locals.user = request.user;
  next();
});

// reusable function to check user is logged in
function mustBeLoggedIn(request, response, next) {
  if (request.user) {
    return next();
  }
  return response.redirect("login");
}

app.get("/", (request, response) => {
  if (request.user) {
    const statement = db.prepare("SELECT * FROM posts WHERE author_id = ? ORDER BY created_at DESC");
    const posts = statement.all(request.user.userId);
    return response.render("dashboard", { posts });
  }
  response.render("homepage");
});

app.get("/logout", mustBeLoggedIn, (request, response) => {
  response.clearCookie("userCookie");
  response.redirect("/");
});

app.get("/login", (request, response) => {
  response.render("login");
});

app.post("/login", (request, response) => {
  let errors = [];

  if (typeof request.body.username !== "string") request.body.username = "";
  if (typeof request.body.password !== "string") request.body.password = "";

  request.body.username = request.body.username.trim();

  if (!request.body.username) errors = ["Invalid username / password"];
  if (!request.body.password) errors = ["Invalid username / password"];

  if (errors.length) {
    return response.render("login", { errors });
  }

  const statement = db.prepare("SELECT * FROM users WHERE username=?");
  const user = statement.get(request.body.username);
  if (!user) {
    errors = ["Invalid username / password"];
    return response.render("login", { errors });
  }
  const matchPassword = bcrypt.compareSync(
    request.body.password,
    user.password
  );
  if (!matchPassword) {
    errors = ["Invalid username / password"];
    return response.render("login", { errors });
  }
  // log user in
  const userToken = jwt.sign(
    {
      exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24,
      color: "blue",
      userId: user.id,
      username: user.username,
    },
    process.env.JWTSECRET
  );

  response.cookie("userCookie", userToken, {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    maxAge: 1000 * 60 * 60 * 24,
  });

  response.redirect("/");
});

app.post("/register", (request, response) => {
  const errors = [];

  if (typeof request.body.username !== "string") request.body.username = "";
  if (typeof request.body.password !== "string") request.body.password = "";

  request.body.username = request.body.username.trim();

  if (!request.body.username) errors.push("Username is required!");
  if (request.body.username && request.body.username.length < 3)
    errors.push("Username must be 3 or more characters");
  if (request.body.username && request.body.username.length > 10)
    errors.push("Username can not exceed 10 characters");

  // check for exisiting record
  const existingUserStatement = db.prepare(
    "SELECT * FROM users WHERE username = ?"
  );
  const exisitingUser = existingUserStatement.get(request.body.username);
  if (exisitingUser) errors.push("Username not available.");

  if (
    request.body.username &&
    !request.body.username.match(/^[a-zA-Z0-9]+$/)
  )
    errors.push("Username can only contain letters and numbers");
  if (!request.body.password) errors.push("Password is required!");
  if (request.body.password && request.body.password.length < 8)
    errors.push("Password must be 12 or more characters");
  if (request.body.password && request.body.password.length > 70)
    errors.push("Password can not exceed 70 characters");

  if (errors.length) {
    return response.render("homepage", { errors });
  }
  // save data in db
  const salt = bcrypt.genSaltSync(10);
  request.body.password = bcrypt.hashSync(request.body.password, salt);
  const statement = db.prepare(
    "INSERT INTO users (username, password) VALUES (?, ?)"
  );
  const result = statement.run(request.body.username, request.body.password);
  const userStatement = db.prepare("SELECT * FROM users WHERE ROWID = ?");
  const insertedUser = userStatement.get(result.lastInsertRowid);
  // log user in
  const userToken = jwt.sign(
    {
      exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24,
      color: "blue",
      userId: insertedUser.id,
      username: insertedUser.username,
    },
    process.env.JWTSECRET
  );
  response.cookie("userCookie", userToken, {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    maxAge: 1000 * 60 * 60 * 24,
  });

  response.redirect("/");
});

app.get("/create-post", mustBeLoggedIn, (request, response) => {
  response.render("create-post");
});

function validatePostReq(request) {
  const errors = [];

  if (typeof request.body.title !== "string") request.body.title = "";
  if (typeof request.body.body !== "string") request.body.body = "";
  // remove any malicious html or js
  request.body.title = sanitizeHTML(request.body.title.trim(), {
    allowedTags: [],
    allowedAttributes: {},
  });
  request.body.body = sanitizeHTML(request.body.body.trim(), {
    allowedTags: [],
    allowedAttributes: {},
  });

  if (!request.body.title) errors.push("Title is required!");
  if (!request.body.body) errors.push("Content is required!");

  return errors;
}

app.post("/create-post", mustBeLoggedIn, (request, response) => {
  const errors = validatePostReq(request);

  if (errors.length) {
    return response.render("create-post", { errors });
  }
  const statement = db.prepare(
    "INSERT INTO posts (title, body, author_id) VALUES (?, ?, ?)"
  );
  const result = statement.run(
    request.body.title,
    request.body.body,
    request.user.userId
  );

  const getPostStatement = db.prepare("SELECT * FROM posts WHERE ROWID = ?");
  const post = getPostStatement.get(result.lastInsertRowid);

  return response.redirect(`/posts/${post.id}`);
});

app.get("/posts/:id", (request, response) => {
  const getPostStatement = db.prepare(
    "SELECT posts.*, users.username FROM posts INNER JOIN users ON posts.author_id = users.id WHERE posts.id = ?"
  );
  const post = getPostStatement.get(request.params.id);

  if (!post) {
    return response.redirect("/");
  }
  const isAuthor = post.author_id === request.user?.userId;
  response.render("single-post", { post, isAuthor });
});

app.get("/edit-post/:id", mustBeLoggedIn, (request, response) => {
  const getPostStatement = db.prepare("SELECT * FROM posts WHERE id = ?");
  const post = getPostStatement.get(request.params.id);

  if (!post || post.author_id !== request.user.userId) {
    return response.redirect("/");
  }
  response.render("edit-post", { post });
});

app.post("/edit-post/:id", mustBeLoggedIn, (request, response) => {
  const getPostStatement = db.prepare("SELECT * FROM posts WHERE id = ?");
  const post = getPostStatement.get(request.params.id);

  if (!post || post.author_id !== request.user.userId) {
    return response.redirect("/");
  }
  const errors = validatePostReq(request);

  if (errors.length) {
    return response.render("edit-post", { errors });
  }
  const statement = db.prepare(
    "UPDATE posts SET title = ?, body = ?, updated_at = ? WHERE id = ?"
  );
  statement.run(
    request.body.title,
    request.body.body,
    new Date().toISOString(),
    request.params.id
  );

  return response.redirect(`/posts/${post.id}`);
});

app.post("/delete-post/:id", mustBeLoggedIn, (request, response) => {
  const getPostStatement = db.prepare("SELECT * FROM posts WHERE id = ?");
  const post = getPostStatement.get(request.params.id);

  if (!post || post.author_id !== request.user.userId) {
    return response.redirect("/");
  }
  const statement = db.prepare("DELETE FROM posts WHERE id = ?");
  statement.run(request.params.id);
  response.redirect("/");
});

app.listen(3000, () => console.log("Server running on port 3000"));
