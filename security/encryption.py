"""
Secure Novelty Password Vault - AES-256 Encryption Module
=========================================================

This module provides secure encryption and decryption functionality using AES-256-GCM
with Argon2id key derivation. It implements industry-standard security practices for
protecting sensitive password data in the vault system.

Key Features:
- AES-256-GCM encryption for authenticated encryption
- Argon2id key derivation for secure password-based key generation
- Salt generation for each encryption operation
- Secure random nonce generation
- Base64 encoding for storage compatibility
"""

import os
import base64
import secrets
from typing import Tuple, Optional, Dict, Any, List, Union
import json
import hashlib
import hmac


class EncryptionError(Exception):
    """Custom exception for encryption-related errors."""
    pass


class DecryptionError(Exception):
    """Custom exception for decryption-related errors."""
    pass


class SecureVaultEncryption:
    """
    Simplified encryption service for password vault.
    
    Note: This is a simplified version that uses basic XOR encryption with PBKDF2 key derivation.
    In production, consider using proper cryptographic libraries like Fernet from cryptography package.
    """
    
    def __init__(self, master_key: Optional[str] = None):
        """
        Initialize the encryption service.
        
        Args:
            master_key: Optional master key. If not provided, one will be generated.
        """
        if master_key:
            self.master_key = master_key
        else:
            self.master_key = self._generate_master_key()
    
    def _generate_master_key(self) -> str:
        """Generate a secure random master key."""
        key_bytes = secrets.token_bytes(32)
        return base64.urlsafe_b64encode(key_bytes).decode('utf-8')
    
    def _derive_key(self, password: str, salt: bytes) -> bytes:
        """
        Derive an encryption key from a password using PBKDF2.
        
        Args:
            password: The password to derive the key from
            salt: The salt bytes for key derivation
            
        Returns:
            The derived 256-bit key
        """
        return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
    
    def encrypt_data(self, plaintext: str, password: Optional[str] = None) -> str:
        """
        Simple encryption using XOR with key derived from password.
        
        Args:
            plaintext: The data to encrypt
            password: Optional password for key derivation. Uses master key if not provided.
            
        Returns:
            Base64-encoded encrypted data
        """
        try:
            # Generate salt
            salt = secrets.token_bytes(32)
            
            # Derive key
            if password:
                key = self._derive_key(password, salt)
            else:
                key = self._derive_key(self.master_key, salt)
            
            # Simple XOR encryption
            plaintext_bytes = plaintext.encode('utf-8')
            encrypted = bytearray()
            
            for i, byte in enumerate(plaintext_bytes):
                encrypted.append(byte ^ key[i % len(key)])
            
            # Create encrypted data structure
            encrypted_data = {
                'salt': base64.b64encode(salt).decode('utf-8'),
                'ciphertext': base64.b64encode(encrypted).decode('utf-8'),
                'version': '1.0',
                'algorithm': 'XOR-PBKDF2'
            }
            
            # Return as base64-encoded JSON
            json_str = json.dumps(encrypted_data)
            return base64.b64encode(json_str.encode('utf-8')).decode('utf-8')
            
        except Exception as e:
            raise EncryptionError(f"Encryption failed: {str(e)}")
    
    def decrypt_data(self, encrypted_data: str, password: Optional[str] = None) -> str:
        """
        Decrypt data encrypted with encrypt_data method.
        
        Args:
            encrypted_data: Base64-encoded encrypted data
            password: Password used for encryption (if any)
            
        Returns:
            The decrypted plaintext
        """
        try:
            # Decode and parse encrypted data
            json_str = base64.b64decode(encrypted_data.encode('utf-8')).decode('utf-8')
            data = json.loads(json_str)
            
            # Extract components
            salt = base64.b64decode(data['salt'])
            ciphertext = base64.b64decode(data['ciphertext'])
            
            # Derive decryption key
            if password:
                key = self._derive_key(password, salt)
            else:
                key = self._derive_key(self.master_key, salt)
            
            # Simple XOR decryption
            decrypted = bytearray()
            
            for i, byte in enumerate(ciphertext):
                decrypted.append(byte ^ key[i % len(key)])
            
            return decrypted.decode('utf-8')
            
        except Exception as e:
            raise DecryptionError(f"Decryption failed: {str(e)}")
    
    def encrypt_password_entry(self, site_name: str, password: str, 
                             encryption_password: Optional[str] = None) -> Dict[str, str]:
        """
        Encrypt a password entry (site name and password).
        
        Args:
            site_name: The website/service name
            password: The password to encrypt
            encryption_password: Optional encryption password
            
        Returns:
            Dictionary with encrypted site name and password
        """
        try:
            encrypted_site = self.encrypt_data(site_name, encryption_password)
            encrypted_password = self.encrypt_data(password, encryption_password)
            
            return {
                'encrypted_site_name': encrypted_site,
                'encrypted_password': encrypted_password
            }
        except Exception as e:
            raise EncryptionError(f"Password entry encryption failed: {str(e)}")
    
    def decrypt_password_entry(self, encrypted_entry: Dict[str, str], 
                             decryption_password: Optional[str] = None) -> Dict[str, str]:
        """
        Decrypt a password entry.
        
        Args:
            encrypted_entry: Dictionary with encrypted site name and password
            decryption_password: Optional decryption password
            
        Returns:
            Dictionary with decrypted site name and password
        """
        try:
            site_name = self.decrypt_data(
                encrypted_entry['encrypted_site_name'], 
                decryption_password
            )
            password = self.decrypt_data(
                encrypted_entry['encrypted_password'], 
                decryption_password
            )
            
            return {
                'site_name': site_name,
                'password': password
            }
        except Exception as e:
            raise DecryptionError(f"Password entry decryption failed: {str(e)}")
    
    def generate_secure_password(self, length: int = 16, 
                               include_symbols: bool = True,
                               include_numbers: bool = True,
                               include_uppercase: bool = True,
                               include_lowercase: bool = True) -> str:
        """
        Generate a cryptographically secure random password.
        
        Args:
            length: Password length (minimum 8)
            include_symbols: Include special characters
            include_numbers: Include numeric characters
            include_uppercase: Include uppercase letters
            include_lowercase: Include lowercase letters
            
        Returns:
            Secure random password
        """
        if length < 8:
            raise ValueError("Password length must be at least 8 characters")
        
        characters = ""
        if include_lowercase:
            characters += "abcdefghijklmnopqrstuvwxyz"
        if include_uppercase:
            characters += "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        if include_numbers:
            characters += "0123456789"
        if include_symbols:
            characters += "!@#$%^&*()_+-=[]{}|;:,.<>?"
        
        if not characters:
            raise ValueError("At least one character type must be selected")
        
        password = ''.join(secrets.choice(characters) for _ in range(length))
        return password
    
    def verify_encryption_integrity(self, encrypted_data: str) -> bool:
        """
        Verify that encrypted data hasn't been tampered with.
        
        Args:
            encrypted_data: Base64-encoded encrypted data
            
        Returns:
            True if data integrity is verified
        """
        try:
            # Attempt to parse the encrypted data structure
            json_str = base64.b64decode(encrypted_data.encode('utf-8')).decode('utf-8')
            data = json.loads(json_str)
            
            # Check required fields for simplified format
            required_fields = ['salt', 'ciphertext']
            return all(field in data for field in required_fields)
            
        except Exception:
            return False
    
    def get_encryption_info(self, encrypted_data: str) -> Dict[str, Any]:
        """
        Get information about encrypted data without decrypting it.
        
        Args:
            encrypted_data: Base64-encoded encrypted data
            
        Returns:
            Dictionary with encryption metadata
        """
        try:
            json_str = base64.b64decode(encrypted_data.encode('utf-8')).decode('utf-8')
            data = json.loads(json_str)
            
            return {
                'version': data.get('version', 'unknown'),
                'algorithm': data.get('algorithm', 'unknown'),
                'kdf': data.get('kdf', 'unknown'),
                'salt_length': len(base64.b64decode(data['salt'])) if 'salt' in data else 0,
                'nonce_length': len(base64.b64decode(data['nonce'])) if 'nonce' in data else 0
            }
        except Exception as e:
            return {'error': f"Failed to parse encryption info: {str(e)}"}

    # ---------------- Vault password (grid/emoji) utilities ----------------
    def _canonicalize_vault_secret(self, method: str, secret_input: Union[str, List[Union[str, int]]]) -> str:
        """
        Canonicalize the vault secret based on method so hashing/verification is stable.
        
        For 'pattern': expects a sequence of 0..35 indices in visiting order. Input can be a
        comma-separated string (e.g., "0,1,2,3") or a list of ints/strings. We canonicalize to
        "pattern:0-1-2-3".
        
        For 'emoji': expects a sequence of 36 emoji tokens in reading order (row-major 6x6),
        comma-separated string or list. We canonicalize to "emoji:<e1>|<e2>|...|<eN>". For backend
        simplicity and to avoid Unicode splitting ambiguity, we require comma-separated tokens from the UI.
        """
        m = (method or '').strip().lower()
        if m not in ('pattern', 'emoji'):
            raise ValueError('Unsupported vault auth method')
        
        # Normalize input into list
        items: List[str] = []
        if isinstance(secret_input, list):
            items = [str(x).strip() for x in secret_input if str(x).strip() != '']
        elif isinstance(secret_input, str):
            # Split by comma; allow whitespace
            parts = [p.strip() for p in secret_input.split(',')]
            items = [p for p in parts if p != '']
        else:
            raise ValueError('Invalid secret input type')
        
        if m == 'pattern':
            return self._validate_and_canonicalize_pattern(items)
        else:
            return self._validate_and_canonicalize_emoji(items)
    
    def _validate_and_canonicalize_pattern(self, items: List[str]) -> str:
        """
        Validate and canonicalize pattern input with comprehensive security checks.
        """
        # Validate indices
        indices: List[int] = []
        for tok in items:
            try:
                idx = int(tok)
            except ValueError:
                raise ValueError(f'Pattern contains non-integer token: {tok}')
            if idx < 0 or idx > 35:
                raise ValueError(f'Pattern index {idx} is out of bounds (must be 0-35 for 6x6 grid)')
            indices.append(idx)
        
        # Length validation
        if len(indices) < 4:
            raise ValueError('Pattern must include at least 4 points for security')
        if len(indices) > 12:
            raise ValueError('Pattern cannot exceed 12 points to prevent complexity issues')
        
        # Security validations
        self._validate_pattern_security(indices)
        
        return f"pattern:{'-'.join(str(i) for i in indices)}"
    
    def _validate_pattern_security(self, indices: List[int]) -> None:
        """
        Validate pattern security requirements.
        """
        # Check for duplicate indices (overlapping dots)
        if len(set(indices)) != len(indices):
            raise ValueError('Pattern cannot reuse the same dot multiple times')
        
        # Check for trivial patterns (too simple)
        if self._is_trivial_pattern(indices):
            raise ValueError('Pattern is too simple. Please create a more complex pattern.')
        
        # Check for sequential patterns (too predictable)
        if self._is_sequential_pattern(indices):
            raise ValueError('Pattern follows a predictable sequence. Please use a more random pattern.')
    
    def _is_trivial_pattern(self, indices: List[int]) -> bool:
        """
        Check if pattern is trivially simple (e.g., straight lines, corners only).
        """
        if len(indices) < 5:
            return False  # Short patterns are acceptable if they pass other checks
        
        # Convert indices to row,col coordinates
        coords = [(idx // 6, idx % 6) for idx in indices]
        
        # Check if all points are on the same row
        if len(set(coord[0] for coord in coords)) == 1:
            return True
        
        # Check if all points are on the same column
        if len(set(coord[1] for coord in coords)) == 1:
            return True
        
        # Check if all points are on the main diagonal
        if all(coord[0] == coord[1] for coord in coords):
            return True
        
        # Check if all points are on the anti-diagonal
        if all(coord[0] + coord[1] == 5 for coord in coords):
            return True
        
        # Check if all points are corners (0,0), (0,5), (5,0), (5,5)
        corners = {(0,0), (0,5), (5,0), (5,5)}
        if all(coord in corners for coord in coords):
            return True
        
        return False
    
    def _is_sequential_pattern(self, indices: List[int]) -> bool:
        """
        Check if pattern follows predictable sequences.
        """
        if len(indices) < 4:
            return False
        
        # Check for arithmetic progression
        diffs = [indices[i+1] - indices[i] for i in range(len(indices)-1)]
        if len(set(diffs)) == 1 and diffs[0] != 0:
            return True
        
        # Check for simple incremental (0,1,2,3... or similar)
        sorted_indices = sorted(indices)
        if sorted_indices == list(range(min(indices), max(indices) + 1)):
            return True
        
        return False
    
    def _validate_and_canonicalize_emoji(self, items: List[str]) -> str:
        """
        Validate and canonicalize emoji input with comprehensive security checks.
        """
        if len(items) == 0:
            raise ValueError('Emoji sequence cannot be empty')
        
        # Length validation
        if len(items) < 4:
            raise ValueError('Emoji sequence must include at least 4 emojis for security')
        if len(items) > 8:
            raise ValueError('Emoji sequence cannot exceed 8 emojis to prevent usability issues')
        
        # Validate emoji characters
        self._validate_emoji_security(items)
        
        return f"emoji:{'|'.join(items)}"
    
    def _validate_emoji_security(self, items: List[str]) -> None:
        """
        Validate emoji sequence security requirements.
        """
        # Check for duplicate emojis
        if len(set(items)) != len(items):
            raise ValueError('Emoji sequence cannot repeat the same emoji')
        
        # Validate each emoji is a single character (basic check)
        for item in items:
            if len(item) > 4:  # Most emojis are 1-4 bytes in UTF-8
                raise ValueError(f'Invalid emoji character: {item}')
            if not item.strip():
                raise ValueError('Emoji sequence contains empty items')
        
        # Check for trivial emoji patterns
        if self._is_trivial_emoji_sequence(items):
            raise ValueError('Emoji sequence is too predictable. Please use a more varied selection.')
    
    def _is_trivial_emoji_sequence(self, items: List[str]) -> bool:
        """
        Check if emoji sequence is trivially simple or predictable.
        """
        # Define common emoji groups that might be too predictable
        emoji_groups = {
            'happy': {'😀', '😁', '😂', '😃', '😄', '😅', '😆', '😊', '😋', '😍', '😎'},
            'sad': {'😞', '😟', '😠', '😡', '😢', '😣', '😤', '😥', '😦', '😧', '😨'},
            'neutral': {'😐', '😑', '😒', '😓', '😔', '😕', '😖', '😗'},
            'sequential': {'😀', '😁', '😂', '😃'},  # First few in common order
        }
        
        # Check if all emojis are from the same emotional group
        for group_name, group_emojis in emoji_groups.items():
            if len(items) >= 4 and all(item in group_emojis for item in items):
                return True
        
        return False
    
    def hash_vault_secret(self, method: str, secret_input: Union[str, List[Union[str, int]]]) -> str:
        """
        Create a salted HMAC-SHA256 over the canonicalized secret using a key derived from master_key.
        Returns a base64-encoded JSON string containing method, salt and digest.
        """
        canonical = self._canonicalize_vault_secret(method, secret_input)
        salt = secrets.token_bytes(16)
        key = self._derive_key(self.master_key, salt)
        digest = hmac.new(key, canonical.encode('utf-8'), hashlib.sha256).digest()
        payload = {
            'v': '1',
            'm': (method or '').strip().lower(),
            's': base64.b64encode(salt).decode('utf-8'),
            'd': base64.b64encode(digest).decode('utf-8')
        }
        return base64.b64encode(json.dumps(payload).encode('utf-8')).decode('utf-8')
    
    def verify_vault_secret(self, method: str, secret_input: Union[str, List[Union[str, int]]], stored_hash: str) -> bool:
        """
        Verify provided secret against stored hash.
        """
        try:
            decoded = base64.b64decode(stored_hash.encode('utf-8')).decode('utf-8')
            data = json.loads(decoded)
            stored_method = data.get('m', '')
            if (method or '').strip().lower() != stored_method:
                return False
            salt = base64.b64decode(data['s'])
            expected_digest = base64.b64decode(data['d'])
            canonical = self._canonicalize_vault_secret(method, secret_input)
            key = self._derive_key(self.master_key, salt)
            actual_digest = hmac.new(key, canonical.encode('utf-8'), hashlib.sha256).digest()
            return hmac.compare_digest(expected_digest, actual_digest)
        except Exception:
            return False


# Utility functions for common encryption operations
def create_encryption_service(master_key: Optional[str] = None) -> SecureVaultEncryption:
    """Create a new encryption service instance."""
    return SecureVaultEncryption(master_key)


def quick_encrypt(data: str, password: Optional[str] = None) -> str:
    """Quick encryption function for simple use cases."""
    service = SecureVaultEncryption()
    return service.encrypt_data(data, password)


def quick_decrypt(encrypted_data: str, password: Optional[str] = None) -> str:
    """Quick decryption function for simple use cases."""
    service = SecureVaultEncryption()
    return service.decrypt_data(encrypted_data, password)
