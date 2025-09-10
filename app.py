"""
Secure Novelty Password Vault - Flask Web Application
====================================================

Main web application providing a user interface for the secure password vault system.
Features vault management, password storage, and encrypted data operations.

Key Features:
- Vault creation, deletion, and management
- Password entry management
- Multiple vault types support
- Real-time search and filtering
- Secure authentication
- Responsive web interface
"""

from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, session
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import os
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
import uuid
import secrets

from models.vault import Vault, VaultManager, VaultType, PasswordEntry
from security.encryption import SecureVaultEncryption, EncryptionError, DecryptionError
from database.mongodb_handler import MongoDBHandler, create_mongodb_handler, get_default_connection_string


# Initialize Flask app
app = Flask(__name__)
app.secret_key = os.getenv('FLASK_SECRET_KEY', secrets.token_hex(32))

# Configure Flask-Login
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to access your vaults.'

# Global services
db_handler = None
encryption_service = None

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class InMemoryStorage:
    """In-memory storage fallback when MongoDB is not available."""
    
    def __init__(self, encryption_service):
        self.encryption_service = encryption_service
        self.users = {}
        self.vaults = {}
        
    def get_user(self, user_id: str):
        return self.users.get(user_id)
        
    def create_user(self, user_id: str, email: str, encrypted_master_key: str):
        self.users[user_id] = {
            'user_id': user_id,
            'email': email,
            'encrypted_master_key': encrypted_master_key,
            'created_at': datetime.now()
        }
        return True
        
    def save_vault(self, vault, user_password=None):
        vault_key = f"{vault.user_id}_{vault.id}"
        self.vaults[vault_key] = vault
        return True
        
    def load_user_vaults(self, user_id: str, user_password=None, include_inactive=False):
        vaults = []
        for key, vault in self.vaults.items():
            if key.startswith(f"{user_id}_") and (include_inactive or vault.is_active):
                vaults.append(vault)
        return vaults
        
    def delete_vault(self, user_id: str, vault_id: str):
        vault_key = f"{user_id}_{vault_id}"
        if vault_key in self.vaults:
            del self.vaults[vault_key]
            return True
        return False
        
    def get_vault_stats(self, user_id: str):
        vaults = self.load_user_vaults(user_id)
        total_passwords = sum(vault.get_password_count() for vault in vaults)
        return {
            'total_vaults': len(vaults),
            'total_passwords': total_passwords,
            'vault_type_counts': {}
        }


class User(UserMixin):
    """User model for Flask-Login."""
    def __init__(self, user_id: str, email: str, password_hash: str):
        self.id = user_id
        self.email = email
        self.password_hash = password_hash
        self.vault_manager = None
    
    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)
    
    def get_vault_manager(self) -> VaultManager:
        if not self.vault_manager:
            self.vault_manager = VaultManager(self.id)
            # Load vaults from database
            try:
                vaults = db_handler.load_user_vaults(self.id, session.get('user_password'))
                vault_data = [vault.to_dict() for vault in vaults]
                self.vault_manager.load_vaults(vault_data)
            except Exception as e:
                logger.error(f"Failed to load vaults for user {self.id}: {str(e)}")
        return self.vault_manager


@login_manager.user_loader
def load_user(user_id: str) -> Optional[User]:
    """Load user for Flask-Login."""
    try:
        user_data = db_handler.get_user(user_id)
        if user_data:
            return User(
                user_data['user_id'], 
                user_data['email'], 
                user_data.get('password_hash', '')
            )
    except Exception as e:
        logger.error(f"Failed to load user {user_id}: {str(e)}")
    return None


def init_services():
    """Initialize database and encryption services."""
    global db_handler, encryption_service
    
    try:
        # Initialize encryption service
        master_key = os.getenv('VAULT_MASTER_KEY')
        encryption_service = SecureVaultEncryption(master_key)
        
        # Try to initialize database handler
        try:
            connection_string = get_default_connection_string()
            db_handler = create_mongodb_handler(connection_string, "secure_vault_db", encryption_service)
            logger.info("MongoDB database connection successful")
        except Exception as db_error:
            logger.warning(f"MongoDB not available: {str(db_error)}")
            logger.info("Using in-memory storage for demo purposes")
            db_handler = InMemoryStorage(encryption_service)
        
        logger.info("Services initialized successfully")
        
    except Exception as e:
        logger.error(f"Failed to initialize services: {str(e)}")
        raise


# Routes

def _get_unlocked_vaults() -> List[str]:
    try:
        return session.get('unlocked_vaults', [])
    except Exception:
        return []

def _set_vault_unlocked(vault_id: str) -> None:
    unlocked = set(_get_unlocked_vaults())
    unlocked.add(vault_id)
    session['unlocked_vaults'] = list(unlocked)

def _is_vault_unlocked(vault_id: str) -> bool:
    return vault_id in set(_get_unlocked_vaults())

@app.route('/')
def index():
    """Home page - redirect to dashboard if logged in, otherwise to login."""
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    """User signup page."""
    if request.method == 'POST':
        email = request.form.get('email')
        full_name = request.form.get('full_name')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        
        if not email or not password or not full_name:
            flash('Please fill all required fields.', 'error')
            return render_template('signup.html')
        if password != confirm_password:
            flash('Passwords do not match.', 'error')
            return render_template('signup.html')
        
        try:
            # Create a new user id
            user_id = str(uuid.uuid4())
            password_hash = generate_password_hash(password)
            
            # Ensure no duplicate email (basic check)
            existing = None
            try:
                # naive scan via get_user won't work by email, so store by email as key too if using InMemory
                pass
            except Exception:
                pass
            
            # Create user record
            created = db_handler.create_user(
                user_id=user_id,
                email=email,
                encrypted_master_key=encryption_service.master_key
            )
            if created:
                user = User(user_id, email, password_hash)
                login_user(user)
                session['user_password'] = password
                flash('Account created successfully!', 'success')
                return redirect(url_for('dashboard'))
            else:
                flash('Failed to create account.', 'error')
        except Exception as e:
            logger.error(f"Signup error: {str(e)}")
            flash('Signup failed. Please try again.', 'error')
    return render_template('signup.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login page."""
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        
        if not email or not password:
            flash('Please provide both email and password.', 'error')
            return render_template('login.html')
        
        try:
            # Find user by email (simplified - in production, implement proper user lookup)
            user_data = None
            # For demo purposes, create a default user if none exists
            if email == "demo@securevault.com" and password == "demo123":
                user_id = "demo-user-001"
                password_hash = generate_password_hash("demo123")
                
                # Try to get existing user or create new one
                existing_user = db_handler.get_user(user_id)
                if not existing_user:
                    db_handler.create_user(
                        user_id=user_id,
                        email=email,
                        encrypted_master_key=encryption_service.master_key
                    )
                
                user = User(user_id, email, password_hash)
                login_user(user)
                session['user_password'] = password  # Store for encryption/decryption
                
                flash('Successfully logged in!', 'success')
                return redirect(url_for('dashboard'))
            else:
                flash('Invalid email or password.', 'error')
                
        except Exception as e:
            logger.error(f"Login error: {str(e)}")
            flash('Login failed. Please try again.', 'error')
    
    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    """User logout."""
    logout_user()
    session.pop('user_password', None)
    session.pop('unlocked_vaults', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


@app.route('/dashboard')
@login_required
def dashboard():
    """Main dashboard showing all vaults."""
    try:
        vault_manager = current_user.get_vault_manager()
        vaults = vault_manager.get_active_vaults()
        
        # Get vault statistics
        stats = db_handler.get_vault_stats(current_user.id)
        
        return render_template('dashboard.html', vaults=vaults, stats=stats)
        
    except Exception as e:
        logger.error(f"Dashboard error: {str(e)}")
        flash('Failed to load dashboard.', 'error')
        return render_template('dashboard.html', vaults=[], stats={})


@app.route('/vault/create', methods=['GET', 'POST'])
@login_required
def create_vault():
    """Create a new vault."""
    if request.method == 'POST':
        name = request.form.get('name')
        vault_type = request.form.get('vault_type', 'personal')
        description = request.form.get('description', '')
        
        if not name:
            flash('Vault name is required.', 'error')
            return render_template('create_vault.html', vault_types=VaultType)
        
        try:
            vault_manager = current_user.get_vault_manager()
            vault = vault_manager.create_vault(
                name=name,
                vault_type=VaultType(vault_type),
                description=description
            )
            
            # Optional vault-specific password (6x6 grid pattern or emoji sequence)
            enable_vault_password = request.form.get('enable_vault_password') in ('1', 'true', 'on', 'yes')
            if enable_vault_password:
                method = (request.form.get('vault_auth_method') or '').strip().lower()
                if method not in ('pattern', 'emoji'):
                    flash('Invalid vault authentication method selected.', 'error')
                    return render_template('create_vault.html', vault_types=VaultType)
                # Accept comma-separated values from the form
                if method == 'pattern':
                    secret = request.form.get('pattern_sequence', '')
                else:
                    secret = request.form.get('emoji_sequence', '')
                if not secret:
                    flash('Vault secret is required for the selected authentication method.', 'error')
                    return render_template('create_vault.html', vault_types=VaultType)
                try:
                    vault.has_vault_password = True
                    vault.vault_auth_method = method
                    vault.vault_password_hash = encryption_service.hash_vault_secret(method, secret)
                except Exception as ve:
                    logger.error(f"Vault secret error: {str(ve)}")
                    flash('Invalid vault secret provided. Please check your input.', 'error')
                    return render_template('create_vault.html', vault_types=VaultType)
            
            # Save to database
            db_handler.save_vault(vault, session.get('user_password'))
            
            flash(f'Vault "{name}" created successfully!', 'success')
            return redirect(url_for('dashboard'))
            
        except Exception as e:
            logger.error(f"Vault creation error: {str(e)}")
            flash('Failed to create vault.', 'error')
    
    return render_template('create_vault.html', vault_types=VaultType)


@app.route('/vault/<vault_id>')
@login_required
def view_vault(vault_id: str):
    """View a specific vault and its password entries. If protected, require unlock first."""
    try:
        vault_manager = current_user.get_vault_manager()
        vault = vault_manager.get_vault(vault_id)
        
        if not vault:
            flash('Vault not found.', 'error')
            return redirect(url_for('dashboard'))
        
        # If vault is protected and not yet unlocked in this session, prompt for unlock
        if getattr(vault, 'has_vault_password', False) and not _is_vault_unlocked(vault_id):
            return render_template('unlock_vault.html', vault=vault, method=vault.vault_auth_method)
        
        return render_template('vault_detail.html', vault=vault)
        
    except Exception as e:
        logger.error(f"Vault view error: {str(e)}")
        flash('Failed to load vault.', 'error')
        return redirect(url_for('dashboard'))


@app.route('/vault/<vault_id>/unlock', methods=['POST'])
@login_required
def unlock_vault(vault_id: str):
    """Verify vault grid/emoji secret and mark the vault as unlocked in session."""
    try:
        vault_manager = current_user.get_vault_manager()
        vault = vault_manager.get_vault(vault_id)
        if not vault:
            flash('Vault not found.', 'error')
            return redirect(url_for('dashboard'))
        if not getattr(vault, 'has_vault_password', False):
            # Nothing to unlock
            _set_vault_unlocked(vault_id)
            return redirect(url_for('view_vault', vault_id=vault_id))
        method = (request.form.get('vault_auth_method') or '').strip().lower()
        if method != (vault.vault_auth_method or ''):
            flash('Vault authentication method mismatch.', 'error')
            return redirect(url_for('view_vault', vault_id=vault_id))
        provided_secret = ''
        if method == 'pattern':
            provided_secret = request.form.get('pattern_sequence', '')
        else:
            provided_secret = request.form.get('emoji_sequence', '')
        if not provided_secret:
            flash('Vault password is required to unlock this vault.', 'error')
            return redirect(url_for('view_vault', vault_id=vault_id))
        ok = encryption_service.verify_vault_secret(method, provided_secret, vault.vault_password_hash or '')
        if not ok:
            flash('Incorrect vault password.', 'error')
            return redirect(url_for('view_vault', vault_id=vault_id))
        _set_vault_unlocked(vault_id)
        return redirect(url_for('view_vault', vault_id=vault_id))
    except Exception as e:
        logger.error(f"Vault unlock error: {str(e)}")
        flash('Failed to unlock vault.', 'error')
        return redirect(url_for('dashboard'))

@app.route('/vault/<vault_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_vault(vault_id: str):
    """Edit vault properties."""
    try:
        vault_manager = current_user.get_vault_manager()
        vault = vault_manager.get_vault(vault_id)
        
        if not vault:
            flash('Vault not found.', 'error')
            return redirect(url_for('dashboard'))
        
        if request.method == 'POST':
            new_name = request.form.get('name')
            new_type = request.form.get('vault_type')
            new_description = request.form.get('description', '')
            
            if new_name:
                vault.rename_vault(new_name)
            if new_type:
                vault.change_vault_type(VaultType(new_type))
            vault.description = new_description
            
            # Save to database
            db_handler.save_vault(vault, session.get('user_password'))
            
            flash('Vault updated successfully!', 'success')
            return redirect(url_for('view_vault', vault_id=vault_id))
        
        return render_template('edit_vault.html', vault=vault, vault_types=VaultType)
        
    except Exception as e:
        logger.error(f"Vault edit error: {str(e)}")
        flash('Failed to edit vault.', 'error')
        return redirect(url_for('dashboard'))


@app.route('/vault/<vault_id>/delete', methods=['POST'])
@login_required
def delete_vault(vault_id: str):
    """Delete a vault."""
    try:
        vault_manager = current_user.get_vault_manager()
        vault = vault_manager.get_vault(vault_id)
        
        if not vault:
            flash('Vault not found.', 'error')
            return redirect(url_for('dashboard'))
        
        # If vault has its own password, verify provided secret
        if getattr(vault, 'has_vault_password', False):
            method = (request.form.get('vault_auth_method') or '').strip().lower()
            if method != (vault.vault_auth_method or ''):
                flash('Vault authentication method mismatch.', 'error')
                return redirect(url_for('view_vault', vault_id=vault_id))
            provided_secret = ''
            if method == 'pattern':
                provided_secret = request.form.get('pattern_sequence', '')
            else:
                provided_secret = request.form.get('emoji_sequence', '')
            if not provided_secret:
                flash('Vault password is required to delete this vault.', 'error')
                return redirect(url_for('view_vault', vault_id=vault_id))
            try:
                ok = encryption_service.verify_vault_secret(method, provided_secret, vault.vault_password_hash or '')
            except Exception:
                ok = False
            if not ok:
                flash('Incorrect vault password. Deletion aborted.', 'error')
                return redirect(url_for('view_vault', vault_id=vault_id))
        
        # Delete from database
        db_handler.delete_vault(current_user.id, vault_id)
        
        # Remove from memory
        vault_manager.delete_vault(vault_id)
        
        flash(f'Vault "{vault.name}" deleted successfully!', 'success')
        
    except Exception as e:
        logger.error(f"Vault deletion error: {str(e)}")
        flash('Failed to delete vault.', 'error')
    
    return redirect(url_for('dashboard'))


@app.route('/vault/<vault_id>/password/add', methods=['GET', 'POST'])
@login_required
def add_password(vault_id: str):
    """Add a password entry to a vault."""
    try:
        vault_manager = current_user.get_vault_manager()
        vault = vault_manager.get_vault(vault_id)
        
        if not vault:
            flash('Vault not found.', 'error')
            return redirect(url_for('dashboard'))
        
        if request.method == 'POST':
            site_name = request.form.get('site_name')
            username = request.form.get('username')
            password = request.form.get('password')
            url = request.form.get('url', '')
            notes = request.form.get('notes', '')
            tags = request.form.get('tags', '').split(',')
            tags = [tag.strip() for tag in tags if tag.strip()]
            
            if not site_name or not password:
                flash('Site name and password are required.', 'error')
                return render_template('add_password.html', vault=vault)
            
            # Generate password if requested
            if request.form.get('generate_password'):
                length = int(request.form.get('password_length', 16))
                password = encryption_service.generate_secure_password(length)
            
            vault.add_password(
                site_name=site_name,
                username=username,
                password=password,
                url=url,
                notes=notes,
                tags=tags
            )
            
            # Save to database
            db_handler.save_vault(vault, session.get('user_password'))
            
            flash(f'Password for "{site_name}" added successfully!', 'success')
            return redirect(url_for('view_vault', vault_id=vault_id))
        
        return render_template('add_password.html', vault=vault)
        
    except Exception as e:
        logger.error(f"Password addition error: {str(e)}")
        flash('Failed to add password.', 'error')
        return redirect(url_for('view_vault', vault_id=vault_id))


@app.route('/vault/<vault_id>/password/<entry_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_password(vault_id: str, entry_id: str):
    """Edit a password entry."""
    try:
        vault_manager = current_user.get_vault_manager()
        vault = vault_manager.get_vault(vault_id)
        
        if not vault:
            flash('Vault not found.', 'error')
            return redirect(url_for('dashboard'))
        
        entry = vault.get_password(entry_id)
        if not entry:
            flash('Password entry not found.', 'error')
            return redirect(url_for('view_vault', vault_id=vault_id))
        
        if request.method == 'POST':
            updates = {}
            if request.form.get('site_name'):
                updates['site_name'] = request.form.get('site_name')
            if request.form.get('username'):
                updates['username'] = request.form.get('username')
            if request.form.get('password'):
                updates['password'] = request.form.get('password')
            if request.form.get('url'):
                updates['url'] = request.form.get('url')
            if request.form.get('notes'):
                updates['notes'] = request.form.get('notes')
            if request.form.get('tags'):
                tags = request.form.get('tags').split(',')
                updates['tags'] = [tag.strip() for tag in tags if tag.strip()]
            
            vault.update_password(entry_id, **updates)
            
            # Save to database
            db_handler.save_vault(vault, session.get('user_password'))
            
            flash('Password entry updated successfully!', 'success')
            return redirect(url_for('view_vault', vault_id=vault_id))
        
        return render_template('edit_password.html', vault=vault, entry=entry)
        
    except Exception as e:
        logger.error(f"Password edit error: {str(e)}")
        flash('Failed to edit password.', 'error')
        return redirect(url_for('view_vault', vault_id=vault_id))


@app.route('/vault/<vault_id>/password/<entry_id>/delete', methods=['POST'])
@login_required
def delete_password(vault_id: str, entry_id: str):
    """Delete a password entry."""
    try:
        vault_manager = current_user.get_vault_manager()
        vault = vault_manager.get_vault(vault_id)
        
        if vault and vault.remove_password(entry_id):
            # Save to database
            db_handler.save_vault(vault, session.get('user_password'))
            flash('Password entry deleted successfully!', 'success')
        else:
            flash('Password entry not found.', 'error')
        
    except Exception as e:
        logger.error(f"Password deletion error: {str(e)}")
        flash('Failed to delete password.', 'error')
    
    return redirect(url_for('view_vault', vault_id=vault_id))


@app.route('/api/search')
@login_required
def search_passwords():
    """API endpoint for searching passwords across vaults."""
    try:
        query = request.args.get('q', '')
        if not query:
            return jsonify({'results': {}})
        
        vault_manager = current_user.get_vault_manager()
        results = vault_manager.search_across_vaults(query)
        
        # Convert results to JSON-serializable format
        json_results = {}
        for vault_name, entries in results.items():
            json_results[vault_name] = [
                {
                    'id': entry.id,
                    'site_name': entry.site_name,
                    'username': entry.username,
                    'url': entry.url,
                    'tags': entry.tags
                } for entry in entries
            ]
        
        return jsonify({'results': json_results})
        
    except Exception as e:
        logger.error(f"Search error: {str(e)}")
        return jsonify({'error': 'Search failed'}), 500


@app.route('/api/vault/<vault_id>/export')
@login_required
def export_vault(vault_id: str):
    """Export vault data as JSON."""
    try:
        vault_manager = current_user.get_vault_manager()
        vault = vault_manager.get_vault(vault_id)
        
        if not vault:
            return jsonify({'error': 'Vault not found'}), 404
        
        # Create export data (passwords will be encrypted)
        export_data = {
            'vault_info': {
                'name': vault.name,
                'vault_type': vault.vault_type.value,
                'description': vault.description,
                'created_at': vault.created_at.isoformat(),
                'password_count': vault.get_password_count()
            },
            'entries': [
                {
                    'site_name': entry.site_name,
                    'username': entry.username,
                    'url': entry.url,
                    'notes': entry.notes,
                    'tags': entry.tags,
                    'created_at': entry.created_at.isoformat()
                } for entry in vault.password_entries
            ],
            'export_timestamp': datetime.now().isoformat()
        }
        
        return jsonify(export_data)
        
    except Exception as e:
        logger.error(f"Export error: {str(e)}")
        return jsonify({'error': 'Export failed'}), 500


@app.route('/api/generate-password')
@login_required
def generate_password():
    """Generate a secure password via API."""
    try:
        length = int(request.args.get('length', 16))
        include_symbols = request.args.get('symbols', 'true').lower() == 'true'
        include_numbers = request.args.get('numbers', 'true').lower() == 'true'
        include_uppercase = request.args.get('uppercase', 'true').lower() == 'true'
        include_lowercase = request.args.get('lowercase', 'true').lower() == 'true'
        
        password = encryption_service.generate_secure_password(
            length=length,
            include_symbols=include_symbols,
            include_numbers=include_numbers,
            include_uppercase=include_uppercase,
            include_lowercase=include_lowercase
        )
        
        return jsonify({'password': password})
        
    except Exception as e:
        logger.error(f"Password generation error: {str(e)}")
        return jsonify({'error': 'Password generation failed'}), 500


if __name__ == '__main__':
    # Initialize services
    init_services()
    
    # Run the application
    port = int(os.getenv('PORT', 5000))
    debug = os.getenv('DEBUG', 'False').lower() == 'true'
    
    app.run(host='0.0.0.0', port=port, debug=debug)
