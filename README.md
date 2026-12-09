# CodeAlpha Login & Registration System (Task 2)

A simple C++ console application demonstrating secure user registration and login. Built for educational purposes as part of the CodeAlpha internship.

## Features
- **Menu-driven console UI**: Register, Login, Exit
- **Input validation**:
  - Username: 3–20 chars, letters/digits/underscore, case-insensitive uniqueness
  - Password: 8+ chars, requires uppercase, lowercase, digit, special char, with confirmation
- **Secure password storage**: Never stores plaintext passwords
  - Random 16-byte salt per user (std::random_device + time)
  - 10,000 iterations of SHA-256 (PBKDF1-style) to slow brute force
- **Constant-time hash comparison** to mitigate timing attacks
- **Session lockout**: 3 failed login attempts per session
- **Masked password input** on Windows (`_getch()`), plain fallback on other OS
- **Self-test mode**: `--selftest` verifies SHA-256 against NIST test vectors
- **Robust file handling**: Creates `users.db` automatically, ignores corrupt lines

## Build & Run
```bash
# Using Make (Windows with mingw32-make)
mingw32-make

# Or direct g++
g++ -std=c++17 -Wall -Wextra -o login.exe main.cpp sha256.cpp auth.cpp

# Run self-test
./login.exe --selftest

# Run the app
./login.exe
```

## Sample Session
```text
1) Register
2) Login
3) Exit
Choice: 1
Username: alice
Password: ********
Confirm password: ********
Registration successful.

1) Register
2) Login
3) Exit
Choice: 1
Username: alice
Username already taken.

1) Register
2) Login
3) Exit
Choice: 1
Username: bob
Password: weak
Password needs at least one uppercase letter.

1) Register
2) Login
3) Exit
Choice: 2
Username: alice
Password: ********
Login successful. Welcome, alice!
```

## How Passwords Are Stored
The file `users.db` contains one line per user:
```
username:salt:hash
```
- `salt` is a 32-character hex string (16 random bytes).
- `hash` is the result of iterating SHA-256 10,000 times over `salt + password`.
- During login, the same computation is performed and compared in constant time.

## Limitations
This project is **educational only** and not production-ready.
- It uses a custom SHA-256 implementation and a simple iterated hash (PBKDF1-like) instead of a proper KDF.
- Real systems should use **bcrypt, scrypt, or Argon2** from a vetted library (e.g., libsodium, OpenSSL).
- No protection against side-channels beyond constant-time comparison; no memory hardening; no TLS/transport security.
- The user database is a plain text file with no integrity protection.

## License
MIT License — see [LICENSE](LICENSE).
