🔐 auth-vault

A production-ready backend authentication service featuring salted password hashing, signed JWT access & refresh token rotation, and role-based access control (RBAC) for protected admin routes.
I built auth-vault to provide a secure, modular, and easy-to-audit authentication foundation that handles modern session security out of the box—eliminating the boilerplate of rewriting auth flows from scratch.

✨ Key Features

• Salted Password Hashing: Secures user credentials at rest using industry-standard cryptographic hashing (e.g., Argon2 / bcrypt) with unique per-user salts.
• Signed JWT Access & Refresh Tokens: Issues short-lived access tokens for stateless API requests paired with long-lived refresh tokens for seamless session persistence.
• Automatic Refresh Token Rotation: Invalidates used refresh tokens upon renewal to detect and mitigate token replay or theft attacks.
• Role-Based Access Control (RBAC): Granular permission middleware (user, admin, etc.) to restrict access to sensitive and administrative endpoints.
• Token Revocation & Logout: Supports explicit session termination and refresh token invalidation.
• Input Validation & Rate Limiting: Protects authentication endpoints against malformed payloads and brute-force login attempts.

🏗️ Authentication & Token Flow

Show Code
Download diagram SVG

🛠️ Tech Stack

(Update these to match your exact implementation)
• Runtime / Language: Node.js / Python / Go
• Framework: Express / FastAPI / NestJS
• Database: PostgreSQL / MongoDB / SQLite
• Cache / Token Store: Redis (optional, for token blacklisting & rate limiting)
• Security: jsonwebtoken / PyJWT, bcrypt / argon2

🚀 Getting Started


1. Clone the Repository

bash
git clone https://github.com/your-username/auth-vault.git
cd auth-vault
Use code with caution.

2. Install Dependencies

bash
# Example for Node.js
npm install

# Example for Python
pip install -r requirements.txt
Use code with caution.

3. Configure Environment Variables

Create a .env file in the root directory based on .env.example:
env
PORT=8080
DATABASE_URL=postgresql://user:password@localhost:5432/auth_vault

JWT_ACCESS_SECRET=your_super_secret_access_key
JWT_REFRESH_SECRET=your_super_secret_refresh_key
ACCESS_TOKEN_EXPIRY=15m
REFRESH_TOKEN_EXPIRY=7d
Use code with caution.

4. Run the Server

bash
# Development mode
npm run dev

# Production mode
npm start
Use code with caution.

📡 API Endpoints


Public Auth Routes


Method	Endpoint	Description	Access
POST
	/api/auth/register	Register a new user account	Public
POST
	/api/auth/login	Authenticate user & issue token pair	Public
POST
	/api/auth/refresh	Rotate refresh token & get new access token	Public (Cookie/Token)
POST
	/api/auth/logout	Revoke active refresh token	Authenticated

Public Auth RoutesExport to Sheets

Protected & RBAC Routes


Method	Endpoint	Description	Required Role
GET
	/api/users/me	Retrieve current user profile	user, admin
GET
	/api/admin/users	List all registered users	admin
PATCH
	/api/admin/users/:id/role	Update a user's RBAC role	admin

Protected & RBAC RoutesExport to Sheets

🧪 Running Tests

bash
# Run unit and integration test suites
npm test
Use code with caution.

🔒 Security Best Practices Included

• Secrets and signing keys are strictly loaded via environment variables.
• Refresh tokens are rotated on every use; reuse of an invalidated token revokes the entire token family.
• Password hashes are never returned in API responses or serialized logs.

📄 License

Distributed under the MIT License. See LICENSE for more information.
