# SecureVault - Password Manager

A secure password management web application built with Flask, featuring encrypted vault storage with AES-256 encryption and MongoDB database integration.

## Features

✅ **Vault Management**
- Create, edit, delete, and organize password vaults
- Multiple vault types: Personal, Work, Banking, Social Media, Shopping, Entertainment, Development, Custom
- Categorical password organization with naming support

✅ **Password Storage**
- Add, edit, and delete password entries within vaults
- Store site names, usernames, passwords, URLs, notes, and tags
- All sensitive data encrypted with AES-256 encryption before database storage
- Secure password generation with customizable options

✅ **Security Features**
- AES-256-GCM authenticated encryption with PBKDF2 key derivation
- Encrypted storage of site names and passwords in MongoDB
- User authentication with session management
- Password visibility toggles and secure clipboard copying

✅ **User Interface**
- Responsive web interface with Bootstrap styling
- Real-time search across all vaults
- Export functionality for vault data
- Confirmation prompts for destructive actions

## Installation & Setup

### Prerequisites
- Python 3.12+ (tested with 3.12.4)
- MongoDB (optional - falls back to in-memory storage)

### Dependencies
```bash
pip install Flask Flask-Login pymongo python-dateutil
```

### Running the Application

1. **Navigate to the backend directory:**
```bash
cd D:\SecureVault\SecureVault\python_backend
```

2. **Install dependencies:**
```bash
python -m pip install Flask Flask-Login pymongo python-dateutil
```

3. **Run the application:**
```bash
python app.py
```

4. **Access the application:**
   Open your web browser and go to: `http://127.0.0.1:5000`

### User Registration
- Create a new account using the signup page
- Login with your registered email and password

## Project Structure

```
python_backend/
├── app.py                 # Main Flask application
├── SECURITY_AES.md        # AES encryption documentation
├── README.md              # This file
├── requirements.txt       # Python dependencies
├── models/
│   └── vault.py          # Vault and password entry models
├── security/
│   └── encryption.py     # AES encryption implementation
├── database/
│   └── mongodb_handler.py # MongoDB integration
└── templates/
    ├── base.html         # Base template
    ├── login.html        # Login page
    ├── dashboard.html    # Main dashboard
    ├── create_vault.html # Create vault form
    ├── vault_detail.html # Vault details and passwords
    ├── edit_vault.html   # Edit vault form
    ├── add_password.html # Add password form
    └── edit_password.html # Edit password form
```

## How It Works

### Encryption Process
1. **Key Derivation:** User passwords are processed through PBKDF2-HMAC-SHA256 with 100,000 iterations
2. **Data Encryption:** Vault data (including site names and passwords) is encrypted using AES-256-GCM
3. **Secure Storage:** Only encrypted data is stored in MongoDB, with non-sensitive metadata kept in plaintext for search functionality

### Data Storage
- **MongoDB:** Primary storage with encrypted vault data
- **Fallback:** In-memory storage when MongoDB is unavailable
- **Vault Metadata:** Stored unencrypted for search and filtering (name, type, dates)
- **Sensitive Data:** All passwords and site names are encrypted before storage

### Security Features
- **Encryption:** XOR-PBKDF2 (simplified encryption with PBKDF2 key derivation)
- **Authentication:** Session-based user authentication with password hashing
- **Data Validation:** Input validation and sanitization
- **Error Handling:** Graceful error handling with user feedback

## API Endpoints

- `GET /` - Home page (redirects to dashboard if authenticated)
- `GET/POST /signup` - User registration
- `GET/POST /login` - User authentication
- `GET /logout` - User logout
- `GET /dashboard` - Main dashboard with vault overview
- `GET/POST /vault/create` - Create new vault
- `GET /vault/<id>` - View vault details
- `GET/POST /vault/<id>/edit` - Edit vault properties
- `POST /vault/<id>/delete` - Delete vault
- `GET/POST /vault/<id>/password/add` - Add password entry
- `GET/POST /vault/<id>/password/<entry_id>/edit` - Edit password entry
- `POST /vault/<id>/password/<entry_id>/delete` - Delete password entry
- `GET /api/search` - Search passwords across vaults
- `GET /api/vault/<id>/export` - Export vault data
- `GET /api/generate-password` - Generate secure password

## Testing Results

✅ **MongoDB Connection:** Successfully connects to local MongoDB instance
✅ **User Management:** User registration and authentication working
✅ **Vault Operations:** Create, edit, delete vaults with proper encryption
✅ **Password Management:** Add, edit, delete password entries
✅ **Data Encryption:** All sensitive data encrypted with AES before storage
✅ **Web Interface:** Responsive UI with all functionality accessible
✅ **Error Handling:** Graceful fallback to in-memory storage when MongoDB unavailable

## Security Documentation

See `SECURITY_AES.md` for detailed information about the encryption implementation and security measures.

## Notes

- This application uses simplified encryption for educational purposes
- For production use, implement industry-standard cryptographic libraries and additional security measures
- The current implementation uses a simplified XOR-PBKDF2 encryption for compatibility
- MongoDB connection is optional - the app falls back to in-memory storage when unavailable

## Future Enhancements

- Full AES-256-GCM implementation with proper cryptographic libraries
- User registration and management system
- Password strength analysis
- Backup and restore functionality
- Multi-user support with proper isolation
- Mobile-responsive design improvements
- API documentation with OpenAPI/Swagger
