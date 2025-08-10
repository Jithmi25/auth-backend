import ballerina/config;
import ballerina/crypto;
import ballerina/http;
import ballerina/jwt;
import ballerina/log;
import ballerina/mime;
import ballerina/random;
import ballerina/time;
import ballerinax/bcrypt;
import ballerinax/mongodb as mongodb;

// ================== CONFIG ==================
configurable string MONGO_URI = ?; // From .env
configurable string DB_NAME = "authdb";
configurable string JWT_SECRET = ?; // From .env
configurable int JWT_EXPIRY = 3600; // 1 hour
configurable int RESET_CODE_EXPIRY = 900; // 15 min

// ================== DB CONNECTION ==================
mongodb:Client mongoClient;
mongodb:Database db;
mongodb:Collection usersCol;
mongodb:Collection resetCol;

// ================== USER MODEL ==================
type Role "DRIVER"|"MECHANIC"|"ADMIN";

type User record {|
    string _id?;
    string email;
    string name;
    string hashedPassword;
    Role[] roles;
    string? phone;
|};

// ================== UTILITIES ==================
function initMongo() returns error? {
    mongoClient = check new (MONGO_URI);
    db = check mongoClient->getDatabase(DB_NAME);
    usersCol = check db->getCollection("users");
    resetCol = check db->getCollection("password_resets");
    log:printInfo("✅ MongoDB connected.");
}

function generateJWT(string email, Role[] roles) returns string|error {
    jwt:JwtHeader header = {alg: "HS256", typ: "JWT"};
    int now = time:currentTime().unixTime();
    jwt:JwtPayload payload = {
        iss: "auth-service",
        sub: email,
        roles: roles,
        iat: now,
        exp: now + JWT_EXPIRY
    };
    return check jwt:createJwt(header, payload, JWT_SECRET);
}

function hashPassword(string password) returns string|error {
    return check bcrypt:hashPassword(password, bcrypt:GEN_SALT);
}

function verifyPassword(string password, string hashed) returns boolean {
    return bcrypt:checkPassword(password, hashed);
}

// ================== AUTH SERVICE ==================
service /auth on new http:Listener(9090) {

    // ---------- SIGNUP ----------
    resource function post signup(http:Caller caller, http:Request req) returns error? {
        json|error payload = req.getJsonPayload();
        if payload is error {
            check caller->respond({error: "Invalid JSON"});
            return;
        }
        string email = <string>payload.email;
        string name = <string>payload.name;
        string password = <string>payload.password;
        Role[] roles = payload.roles is json ? <Role[]>payload.roles : ["DRIVER"];

        var existing = check usersCol->findOne({email: email});
        if existing is record {} {
            check caller->respond({error: "Email already registered"});
            return;
        }

        string hashed = check hashPassword(password);
        _ = check usersCol->insertOne({email, name, hashedPassword: hashed, roles});

        check caller->respond({message: "Signup successful"});
    }

    // ---------- LOGIN ----------
    resource function post login(http:Caller caller, http:Request req) returns error? {
        json|error payload = req.getJsonPayload();
        if payload is error {
            check caller->respond({error: "Invalid JSON"});
            return;
        }
        string email = <string>payload.email;
        string password = <string>payload.password;

        var userDoc = check usersCol->findOne({email: email});
        if userDoc is record {} {
            string hashed = <string>userDoc.hashedPassword;
            if verifyPassword(password, hashed) {
                string token = check generateJWT(email, <Role[]>userDoc.roles);
                check caller->respond({token});
                return;
            }
        }
        check caller->respond({error: "Invalid email or password"});
    }

    // ---------- FORGOT PASSWORD ----------
    resource function post forgot(http:Caller caller, http:Request req) returns error? {
        json|error payload = req.getJsonPayload();
        if payload is error {
            check caller->respond({error: "Invalid JSON"});
            return;
        }
        string email = <string>payload.email;
        var userDoc = check usersCol->findOne({email: email});
        if !(userDoc is record {}) {
            check caller->respond({error: "User not found"});
            return;
        }

        string code = check random:createNumericString(6);
        int expiresAt = time:currentTime().unixTime() + RESET_CODE_EXPIRY;
        _ = check resetCol->insertOne({email, code, expiresAt});

        // In production: send via email
        check caller->respond({message: "Reset code generated", code}); // Code returned for testing
    }

    // ---------- RESET PASSWORD ----------
    resource function post reset(http:Caller caller, http:Request req) returns error? {
        json|error payload = req.getJsonPayload();
        if payload is error {
            check caller->respond({error: "Invalid JSON"});
            return;
        }
        string email = <string>payload.email;
        string code = <string>payload.code;
        string newPassword = <string>payload.newPassword;

        var resetDoc = check resetCol->findOne({email: email, code: code});
        if !(resetDoc is record {}) {
            check caller->respond({error: "Invalid code"});
            return;
        }
        int now = time:currentTime().unixTime();
        if now > <int>resetDoc.expiresAt {
            check caller->respond({error: "Code expired"});
            return;
        }

        string hashed = check hashPassword(newPassword);
        _ = check usersCol->updateOne({email: email}, {$set: {hashedPassword: hashed}});
        _ = check resetCol->deleteOne({email: email, code: code});

        check caller->respond({message: "Password reset successful"});
    }

    // ---------- PROFILE ----------
    resource function get profile(http:Caller caller, http:Request req) returns error? {
        string? authHeader = req.getHeader("Authorization");
        if authHeader is () || !authHeader.startsWith("Bearer ") {
            check caller->respond({error: "Missing token"});
            return;
        }
        string token = authHeader.substring(7);
        var verified = jwt:verify(token, JWT_SECRET, jwt:HS256);
        if verified is jwt:JwtPayload {
            string email = <string>verified.sub;
            var userDoc = check usersCol->findOne({email: email});
            if userDoc is record {} {
                userDoc.hashedPassword = "********";
                check caller->respond(userDoc);
                return;
            }
        }
        check caller->respond({error: "Invalid token"});
    }
}

// ================== MAIN ==================
public function main() returns error? {
    check initMongo();
    log:printInfo("🚀 Auth service running on http://localhost:9090/auth");
}
