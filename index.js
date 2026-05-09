import express from "express";
import bodyParser from "body-parser";
import pg from "pg";
import bcrypt from "bcrypt";
import session from "express-session";
import passport from "passport";
import { Strategy } from "passport-local";

const app = express();
const port = 3000;
const saltRounds = 10;

app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static("public"));

app.use(session({
  secret: "TOPSECRETWORD",
  resave: false,
  saveUninitialized: true,
  cookie:
  {
    maxAge: 1000 * 60 * 60 * 24, //1 day
  },
}));
app.use(passport.initialize());
app.use(passport.session());

const db = new pg.Client({
  user: "postgres",
  host: "localhost",
  database: "AuthenticationLevel1",
  password: "ChibaKing82",
  port: 5432,
});
db.connect();

app.get("/", (req, res) => {
  res.render("home.ejs");
});

app.get("/login", (req, res) => {
  res.render("login.ejs");
});

app.get("/register", (req, res) => {
  res.render("register.ejs");
});

app.get("/secrets", (req, res) => {
  console.log(req.user);
  if (req.isAuthenticated())//this method is provided by passport to check if the user is authenticated or not
  {
    res.render("secrets.ejs");
  }
  else
  {
    res.redirect("/login");
  }
});

app.post("/register", async (req, res) => {
  const email = req.body.username;
  const password = req.body.password;

  try {
    const checkResult = await db.query("SELECT * FROM users WHERE email = $1", [
      email,
    ]);

    if (checkResult.rows.length > 0) {
      res.send("Email already exists. Try logging in.");
    } else {
      //hashing the password and saving it in the database
      bcrypt.hash(password, saltRounds, async (err, hash) => {
        if (err) {
          console.error("Error hashing password:", err);
        } else {
          console.log("Hashed Password:", hash);
          const result = await db.query(
            "INSERT INTO users (email, password) VALUES ($1, $2) RETURNING *",
            [email, hash]
          );//RETURNING returns the newly inserted user data and we can access them through the variable "result"
          
          const user = result.rows[0];//we can access the newly inserted user data through result.rows{0] and we can pass that user data to the session using passport's serializeUser method and then we can access that user data in the request object of the secrets route using passport's deserializedUser method and then we can use that user data to render the secrets page }
          req.login(user, (err) =>{
            console.log(err);
             res.render("secrets.ejs");
          });//login method is provided by passport to log the user in and it will call the serializeUser method to save the user data to the session and then we can access that user data in the request object of the secrets route using passport's deserializedUser method and then we can use that user data to render the secrets page
         
        }
      });
    }
  } catch (err) {
    console.log(err);
  }
});

//app.post("/login", async (req, res) => {
  //const email = req.body.username;
  //const loginPassword = req.body.password;
//don't need to grab emai and password using bodyparser because passport will do that for us and pass it to the verify callback function of the strategy
  
//});

app.post("/login", passport.authenticate("local", 
  {
    successRedirect: "/secrets",
    failureRedirect: "/login",
    failureFlash: true,
  }
));//we use passport as middleware to handle the login authentication process, it will call the verify callback function of the strategy we defined below and pass the username and password entered by the user in the login form to that function

passport.use(new Strategy(async function verify(username, password, cb)//username and password name should match with the name attribute in the input fields of the login form
{
  console.log(username, password);
    try {
              const result = await db.query("SELECT * FROM users WHERE email = $1", [
                username, //using the username parameter passed by passport which is the email entered by the user in the login form
              ]);

              if (result.rows.length > 0)
              {
                    const user = result.rows[0];
                    const storedHashedPassword = user.password;
                    bcrypt.compare(password, storedHashedPassword, (err, result) =>
                    {
                      if (err)
                      {
                            return cb(err);
                            //console.error("Error comparing passwords:", err);
                      } else
                      {
                            if (result)
                            {
                              return cb(null, user);
                              //res.render("secrets.ejs");
                            }
                            else
                            {
                              return cb(null, false, {message: "Incorrect Password"});
                              //res.send("Incorrect Password");
                            }
                      }
                    });
              }
              else
              {
                return cb("user not found");
                //res.send("User not found");
              }
      } catch (err)
      {
              return cb(err);
              //console.log(err);
      }
}));

passport.serializeUser(function(user, cb){//save the data of the user who is logged in to local storage or cookie
  cb(null, user);//we can use the callback to pass the user data to the session
});

passport.deserializeUser(function(user, cb){//get the data of the user who is logged in from local storage or cookie
  cb(null, user);//we can use the callback to pass the user data to the request object
});

app.listen(port, () => {
  console.log(`Server running on port ${port}`);
});
