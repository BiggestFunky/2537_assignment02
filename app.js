require('./utils.js');
require('dotenv').config();
const express = require('express');
const session = require('express-session');
const MongoStore = require('connect-mongo').default || require('connect-mongo');
const bcrypt = require('bcrypt');
const Joi = require('joi');
const mongoSanitize = require('express-mongo-sanitize');
const saltRounds = 12;

const app = express();
const PORT = process.env.PORT || 3000;
const expireTime = 1 * 60 * 60 * 1000; //expires after 1 hour

const mongodb_host = process.env.MONGODB_HOST;
const mongodb_user = process.env.MONGODB_USER;
const mongodb_password = process.env.MONGODB_PASSWORD;
const mongodb_user_database = process.env.MONGODB_USER_DATABASE;
const mongodb_session_database = process.env.MONGODB_SESSION_DATABASE;
const mongodb_session_secret = process.env.MONGODB_SESSION_SECRET;
const node_session_secret = process.env.NODE_SESSION_SECRET;

const { database } = include('databaseConnection');
const userCollection = database.db(mongodb_user_database).collection('users');

app.set('view engine', 'ejs');

app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use((req, _res, next) => {
    Object.defineProperty(req, 'query', {
        ...Object.getOwnPropertyDescriptor(req, 'query'),
        value: req.query,
        writable: true,
    });
    next();
});
app.use(mongoSanitize({ replaceWith: '%' }));

const mongoStore = MongoStore.create({
    mongoUrl: `mongodb+srv://${mongodb_user}:${mongodb_password}@${mongodb_host}/${mongodb_session_database}`,
    crypto: { secret: mongodb_session_secret }
});

app.use(session({
    secret: node_session_secret,
    store: mongoStore,
    saveUninitialized: false,
    resave: true,
    cookie: { maxAge: expireTime }
}));

// home
app.get('/', (req, res) => {
    res.render('index', {
        authenticated: req.session.authenticated || false,
        name: req.session.name || ''
    });
});

//signup
app.get('/signup', (req, res) => {
    res.render('signup');
});

app.post('/signupSubmit', async (req, res) => {
    const { name, email, password } = req.body;

    if (!name) { res.send(`Name is required. <a href='/signup'>Try again</a>`); return; }
    if (!email) { res.send(`Email is required. <a href='/signup'>Try again</a>`); return; }
    if (!password) { res.send(`Password is required. <a href='/signup'>Try again</a>`); return; }

    const schema = Joi.object({
        name: Joi.string().max(50).required(),
        email: Joi.string().email().required(),
        password: Joi.string().max(20).required()
    });

    const validationResult = schema.validate({ name, email, password });
    if (validationResult.error != null) {
        res.send(`Invalid input. <a href='/signup'>Try again</a>`);
        return;
    }

    const hashedPassword = await bcrypt.hash(password, saltRounds);
    await userCollection.insertOne({ name, email, password: hashedPassword, user_type: 'user' });

    req.session.authenticated = true;
    req.session.name = name;
    req.session.email = email;
    req.session.user_type = 'user';
    res.redirect('/members');
});

//login
app.get('/login', (req, res) => {
    res.render('login', { msg: req.query.msg || '' });
});

app.post('/loginSubmit', async (req, res) => {
    const { email, password } = req.body;

    const schema = Joi.object({
        email: Joi.string().email().required(),
        password: Joi.string().max(20).required()
    });

    const validationResult = schema.validate({ email, password });
    if (validationResult.error != null) {
        res.redirect('/login?msg=Invalid input.');
        return;
    }

    const result = await userCollection.find({ email }).project({ name: 1, email: 1, password: 1, user_type: 1 }).toArray();

    if (result.length != 1) {
        res.redirect('/login?msg=User not found.');
        return;
    }

    if (await bcrypt.compare(password, result[0].password)) {
        req.session.authenticated = true;
        req.session.name = result[0].name;
        req.session.email = email;
        req.session.user_type = result[0].user_type;
        res.redirect('/members');
    } else {
        res.redirect('/login?msg=Invalid email/password combination.');
    }
});

//members
app.get('/members', (req, res) => {
    if (!req.session.authenticated) {
        res.redirect('/');
        return;
    }
    res.render('members', { name: req.session.name });
});

//admin
app.get('/admin', async (req, res) => {
    if (!req.session.authenticated) {
        res.redirect('/login');
        return;
    }
    if (req.session.user_type !== 'admin') {
        res.status(403).render('403', { authenticated: true });
        return;
    }
    const users = await userCollection.find().project({ name: 1, email: 1, user_type: 1 }).toArray();
    res.render('admin', { users });
});

//promote
app.get('/promoteUser', async (req, res) => {
    const email = req.query.email;
    await userCollection.updateOne({ email }, { $set: { user_type: 'admin' } });
    res.redirect('/admin');
});

//demote
app.get('/demoteUser', async (req, res) => {
    const email = req.query.email;
    await userCollection.updateOne({ email }, { $set: { user_type: 'user' } });
    res.redirect('/admin');
});

//logout
app.get('/logout', (req, res) => {
    req.session.destroy();
    res.redirect('/');
});

app.use(express.static(__dirname + '/public'));

// 404
app.use((req, res) => {
    res.status(404).render('404', { authenticated: req.session.authenticated || false });
});

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT} - http://localhost:${PORT}`);
});