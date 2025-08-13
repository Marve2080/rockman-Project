import 'dotenv/config'
import jwt from "jsonwebtoken"
import bcrypt from "bcrypt"
import express from "express"
import cookieParser from "cookie-parser";
import Database from 'better-sqlite3';
const db = new Database('rockApp.db');
db.pragma('journal_mode = WAL');

 // database setup starts here
    const createTables = db.transaction(() => {
        db.prepare(
            `
            CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username STRING NOT NULL UNIQUE,
            password STRING NOT NULL
            )
            `
        ).run()
    })

    createTables()
//database setup ends here
const app = express()
const PORT = process.env.PORT || 443;

app.set("view engine", "ejs");
app.use(express.urlencoded({extended: false}));
app.use(express.static("public"));
app.use(cookieParser())

app.use(function (req, res, next) {
    res.locals.errors = []

    //try to decode incoming cookie
    try{
        const decoded = jwt.verify(req.cookies.rockSimpleApp, process.env.JWTSECRET)
        req.user = decoded
    } catch(err) {
        req.user =false
    }

    res.locals.user = req.user
    console.log(req.user)
    next()
})

app.get("/", (req, res) => {
    if(req.user){
        return res.render("dashboard")
    }
    res.render("homepage")
});

app.get("/dashboard", (req, res) => {
    if (!req.user) {
        return res.redirect("/login");
    }
    res.render("dashboard", { username: req.user.username });
});


app.get("/login", (req, res) => {
    res.render("login", { errors: [] });
});


app.get("/logout", (req, res) => {
    res.clearCookie("rockSimpleApp")
    res.redirect("/")
})

app.get("/create",(req, res) => {
    res.render("create")
})

app.post("/login", (req, res) => {
    let errors = []

    if(typeof req.body.username !== "string") req.body.username = ""
    if(typeof req.body.password !== "string") req.body.password = ""

    if(req.body.username.trim() == "") errors= ["Invalid username / password"]
    if(req.body.password == "") errors= ["Invalid username / password"]
    
    if(errors.length) {
        return res.render("login", {errors})
    }

    const userInQuestionStatement = db.prepare("SELECT * FROM users WHERE USERNAME = ?")
    const userInQuestion = userInQuestionStatement.get(req.body.username)

    if(!userInQuestion){
        errors = ["Invalid username / password."]
        return res.render("login", {errors})
    }

    const matchOrNot = bcrypt.compareSync(req.body.password, userInQuestion.password)
    if(!matchOrNot){
        errors = ["Invalid username / password."]
        return res.render("login", {errors})
    }

     const ourTokenValue = jwt.sign(
        {exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24, skyColor: "blue", userid: userInQuestion.id, username: userInQuestion.username}, process.env.JWTSECRET)

   res.cookie("rockSimpleApp",ourTokenValue,{
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    maxAge: 1000 *60 *60 *24
   })
    res.redirect("/")
    })

app.post("/register", (req, res) => {
    const errors = []

    if(typeof req.body.username !== "string") req.body.username = ""
    if(typeof req.body.password !== "string") req.body.password = ""

    req.body.username = req.body.username.trim()

    if(!req.body.username) errors.push("You must provide a username.")
    if(req.body.username && req.body.username.length < 4) errors.push("Username must be atleast 4 characters.")
    if(req.body.username && req.body.username.length > 10) errors.push("Username cannot exceed 10 characters.")
    if(req.body.username && !req.body.username.match(/^[a-zA-Z0-9]+$/))errors.push("Username can only contain numbers and letters")
    
    // check if username exists already

    const usernameStatement = db.prepare("SELECT * FROM users WHERE username =?")
    const usernameCheck = usernameStatement.get(req.body.username)

    if (usernameCheck) errors.push("That username is already taken.")
    
    if(!req.body.password) errors.push("You must provide a password.")
    if(req.body.password && req.body.password.length < 8) errors.push("Password must be atleast 8 characters.")
    if(req.body.password && req.body.password.length > 15) errors.push("Password cannot exceed 15 characters.")
    
    if (errors.length) {
        return res.render("create", {errors})
    }
   // save the new user into a database
   const salt = bcrypt.genSaltSync(10)
   req.body.password = bcrypt.hashSync(req.body.password, salt)
   const ourStatement = db.prepare("INSERT INTO users (username, password) VALUES (?,?)")
   const result = ourStatement.run(req.body.username, req.body.password)

   const lookupStatement = db.prepare("SELECT * FROM users WHERE ROWID =?")
   const ourUser = lookupStatement.get(result.lastInsertRowid)

   //log the user in by giving them a cookie
    const ourTokenValue = jwt.sign(
        {exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24, skyColor: "blue", userid: ourUser.id, username: ourUser.username}, process.env.JWTSECRET)

   res.cookie("rockSimpleApp",ourTokenValue,{
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    maxAge: 1000 *60 *60 *24
   })
   res.redirect("/")
    })

app.listen(PORT, () =>{
    console.log(`Server is running in port ${PORT}`);
});