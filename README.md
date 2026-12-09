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
- **Improved input flow**: Invalid input re-prompts the same field; type `0` or `back` to cancel at any prompt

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

### Main Menu (accepts numbers or words)
```text
=== Main Menu ===
1) Register   (or type 'register')
2) Login      (or type 'login')
3) Exit       (or type 'exit')
Choice: register
```

### Registration (re-prompts on invalid input, keeps valid fields)
```text
=== Registration ===
Type 0 or 'back' at any prompt to return to the main menu.
Username (3-20 chars, letters/digits/underscore): alice.
Invalid username. Must be 3-20 chars, letters, digits, underscore only.
Username (3-20 chars, letters/digits/underscore): alice
Password (or 0/back to cancel): weak
Password must be at least 8 characters.
Password (or 0/back to cancel): Password123!
Confirm password (or 0/back to re-enter password): Password123
Passwords do not match. Try again or type 0/back to re-enter password.
Confirm password (or 0/back to re-enter password): Password123!
Registration successful.
```

### Login (username asked once, password retried up to 3 times)
```text
=== Login ===
Type 0 or 'back' at the username prompt to return to the main menu.
Username: alice
Attempt 1 of 3
Password (or 0/back to cancel): wrongpass
Invalid username or password.
Attempt 2 of 3
Password (or 0/back to cancel): wrongpass
Invalid username or password.
Attempt 3 of 3
Password (or 0/back to cancel): Password123!
Login successful. Welcome, alice!
```

### Lockout after 3 failed attempts
```text
=== Login ===
Username: alice
Attempt 1 of 3
Password (or 0/back to cancel): wrong1
Invalid username or password.
Attempt 2 of 3
Password (or 0/back to cancel): wrong2
Invalid username or password.
Attempt 3 of 3
Password (or 0/back to cancel): wrong3
Invalid username or password.
Too many failed attempts. Goodbye.
```

### Cancel at any prompt
```text
=== Registration ===
Username (3-20 chars, letters/digits/underscore): 0
=== Main Menu ===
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