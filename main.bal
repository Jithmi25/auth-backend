import ballerina/crypto;
import ballerina/http;
import ballerina/jwt;
import ballerina/log;
import ballerina/mime;
import ballerina/random;
import ballerina/time;
import ballerinax/mongodb as mongodb;

// ================== CONFIG ==================
configurable string MONGO_URI = ?; // From .env
configurable string DB_NAME = "authdb";
configurable string JWT_SECRET = ?; // From .env
configurable int JWT_EXPIRY = 3600; // 1 hour
configurable int RESET_CODE_EXPIRY = 900; // 15 minutes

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

string password = "mySecurePassword";
// Hash using BCrypt (default work factor 12)
string bcryptHash = check crypto:hashBcrypt(password);
boolean isValid = check crypto:verifyBcrypt(password, bcryptHash);

// You can also use Argon2id:
string argonHash = check crypto:hashArgon2(password);
// Verify it:
boolean argonValid = check crypto:verifyArgon2(password, argonHash);

function initMongo() returns error? {
    mongodb:ConnectionConfig mongoConfig = {
        connection: MONGO_URI // directly assign string URI here
    };
    mongoClient = check new (mongoConfig);
    db = check mongoClient->getDatabase(DB_NAME);
    usersCol = check db->getCollection("users");
    resetCol = check db->getCollection("password_resets");
    log:printInfo("✅ MongoDB connected.");
}

function hashPassword(string password) returns string|error {
    return crypto:hashBcrypt(password); // built-in bcrypt hashing
}

function verifyPassword(string password, string hashed) returns boolean|error {
    return crypto:verifyBcrypt(password, hashed);
}

public function createJwtToken() returns string|error {
    // Create the JWT header with HS256 algorithm
    jwt:JwtHeader header = {
        typ: "JWT",
        alg: "HS256"
    };
    // Define claims
    jwt:JwtClaims claims = {
        issuer: "your_issuer",
        subject: "user_id_123",
        expirationTime: time:currentTime().plusSeconds(3600),  // 1 hour expiration
        issuedAt: time:currentTime()
    };

    // Your secret key as string
    string secretKey = "your-secret-key";

    // Generate the JWT token
    string|error token = jwt:generateToken(header, claims, secretKey);

    if token is string {
        io:println("JWT Token: ", token);
    } else {
        error err = token;
        io:println("Error generating token: ", err.message());
    }
}

// ================== AUTH SERVICE ==================
service /auth on new http:Listener(9090) {

    // ---------- SIGNUP ----------
    resource function post signup(http:Caller caller, http:Request req) returns error? {
        json|error payload = req.getJsonPayload();
        if (payload is error) {
            check caller->respond({error: "Invalid JSON"});
            return;
        }

        // Extract and validate email
        if (payload.email is string) {
            string email = payload.email;
        } else {
            check caller->respond({error: "Invalid or missing email"});
            return;
        }

        // Extract and validate name
        if (payload.name is string) {
            string name = payload.name;
        } else {
            check caller->respond({error: "Invalid or missing name"});
            return;
        }

        // Extract and validate password
        if (payload.password is string) {
            string password = payload.password;
        } else {
            check caller->respond({error: "Invalid or missing password"});
            return;
        }

        // Extract roles, default to ["DRIVER"]
        Role[] roles = ["DRIVER"];
        if (payload.roles is json) {
            json rolesJson = payload.roles;
            if (rolesJson is json[]) {
                Role[] tempRoles = [];
                foreach var roleItem in rolesJson {
                    if (roleItem is string) {
                        tempRoles.push(<Role>roleItem);
                    }
                }
                if (tempRoles.length() > 0) {
                    roles = tempRoles;
                }
            }
        }

        // Check if email already registered
        var existing = check usersCol->findOne({email: email});
        if (existing is record {}) {
            check caller->respond({error: "Email already registered"});
            return;
        }

        // Hash password and insert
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
            if check verifyPassword(password, hashed) {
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
        check caller->respond({message: "Reset code generated", code}); // Returning code only for testing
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
        jwt:Verifier verifier = check new ("HS256", JWT_SECRET.toBytes());
        var verified = verifier.verifyJwt(token);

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
