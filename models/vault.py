"""
Secure Novelty Password Vault - Core Vault Management System
============================================================

This module implements the core vault functionality for the secure password manager.
It provides vault creation, deletion, renaming, and categorization features with
support for multiple vault types.
"""

from datetime import datetime
from dateutil import parser as dateparser
from enum import Enum
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
import uuid


class VaultType(Enum):
    """Enumeration of supported vault types for different password categories."""
    PERSONAL = "personal"
    WORK = "work"
    BANKING = "banking"
    SOCIAL_MEDIA = "social_media"
    SHOPPING = "shopping"
    ENTERTAINMENT = "entertainment"
    DEVELOPMENT = "development"
    CUSTOM = "custom"


@dataclass
class PasswordEntry:
    """Represents a single password entry within a vault."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    site_name: str = ""
    username: str = ""
    password: str = ""  # This will be encrypted before storage
    url: Optional[str] = None
    notes: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.now)
    updated_at: datetime = field(default_factory=datetime.now)
    tags: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert password entry to dictionary for MongoDB storage."""
        return {
            "id": self.id,
            "site_name": self.site_name,
            "username": self.username,
            "password": self.password,  # Will be encrypted
            "url": self.url,
            "notes": self.notes,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "tags": self.tags
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PasswordEntry":
        """Create PasswordEntry from dictionary (MongoDB document)."""
        def parse_dt(val):
            if isinstance(val, str):
                try:
                    return dateparser.parse(val)
                except Exception:
                    return datetime.now()
            return val or datetime.now()
        return cls(
            id=data.get("id", str(uuid.uuid4())),
            site_name=data.get("site_name", ""),
            username=data.get("username", ""),
            password=data.get("password", ""),  # Will be decrypted
            url=data.get("url"),
            notes=data.get("notes"),
            created_at=parse_dt(data.get("created_at")),
            updated_at=parse_dt(data.get("updated_at")),
            tags=data.get("tags", [])
        )


@dataclass
class Vault:
    """
    Represents a secure vault for storing categorized passwords.
    
    Each vault has a specific type and can contain multiple password entries.
    Vaults support operations like adding, removing, and organizing passwords.
    Now includes vault-specific password protection via emoji or pattern authentication.
    """
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    vault_type: VaultType = VaultType.PERSONAL
    description: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.now)
    updated_at: datetime = field(default_factory=datetime.now)
    user_id: str = ""  # Reference to the owner user
    is_active: bool = True
    password_entries: List[PasswordEntry] = field(default_factory=list)
    # Vault password protection
    has_vault_password: bool = False
    vault_auth_method: Optional[str] = None  # 'emoji' or 'pattern'
    vault_password_hash: Optional[str] = None  # Encrypted vault password
    
    def add_password(self, site_name: str, username: str, password: str, 
                    url: Optional[str] = None, notes: Optional[str] = None, 
                    tags: List[str] = None) -> PasswordEntry:
        """Add a new password entry to the vault."""
        if tags is None:
            tags = []
            
        entry = PasswordEntry(
            site_name=site_name,
            username=username,
            password=password,
            url=url,
            notes=notes,
            tags=tags
        )
        
        self.password_entries.append(entry)
        self.updated_at = datetime.now()
        return entry
    
    def remove_password(self, entry_id: str) -> bool:
        """Remove a password entry from the vault by ID."""
        for i, entry in enumerate(self.password_entries):
            if entry.id == entry_id:
                del self.password_entries[i]
                self.updated_at = datetime.now()
                return True
        return False
    
    def update_password(self, entry_id: str, **kwargs) -> bool:
        """Update an existing password entry."""
        for entry in self.password_entries:
            if entry.id == entry_id:
                for key, value in kwargs.items():
                    if hasattr(entry, key):
                        setattr(entry, key, value)
                entry.updated_at = datetime.now()
                self.updated_at = datetime.now()
                return True
        return False
    
    def get_password(self, entry_id: str) -> Optional[PasswordEntry]:
        """Retrieve a specific password entry by ID."""
        for entry in self.password_entries:
            if entry.id == entry_id:
                return entry
        return None
    
    def search_passwords(self, query: str) -> List[PasswordEntry]:
        """Search for password entries by site name, username, or tags."""
        query = query.lower()
        results = []
        
        for entry in self.password_entries:
            if (query in entry.site_name.lower() or 
                query in entry.username.lower() or
                any(query in tag.lower() for tag in entry.tags) or
                (entry.notes and query in entry.notes.lower())):
                results.append(entry)
        
        return results
    
    def get_passwords_by_tag(self, tag: str) -> List[PasswordEntry]:
        """Get all password entries with a specific tag."""
        return [entry for entry in self.password_entries if tag in entry.tags]
    
    def rename_vault(self, new_name: str) -> None:
        """Rename the vault."""
        self.name = new_name
        self.updated_at = datetime.now()
    
    def change_vault_type(self, new_type: VaultType) -> None:
        """Change the vault type."""
        self.vault_type = new_type
        self.updated_at = datetime.now()
    
    def deactivate_vault(self) -> None:
        """Deactivate the vault (soft delete)."""
        self.is_active = False
        self.updated_at = datetime.now()
    
    def activate_vault(self) -> None:
        """Reactivate a deactivated vault."""
        self.is_active = True
        self.updated_at = datetime.now()
    
    def get_password_count(self) -> int:
        """Get the total number of password entries in the vault."""
        return len(self.password_entries)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert vault to dictionary for MongoDB storage."""
        return {
            "id": self.id,
            "name": self.name,
            "vault_type": self.vault_type.value,
            "description": self.description,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "user_id": self.user_id,
            "is_active": self.is_active,
            "password_entries": [entry.to_dict() for entry in self.password_entries],
            "has_vault_password": self.has_vault_password,
            "vault_auth_method": self.vault_auth_method,
            "vault_password_hash": self.vault_password_hash
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Vault":
        """Create Vault from dictionary (MongoDB document)."""
        def parse_dt(val):
            if isinstance(val, str):
                try:
                    return dateparser.parse(val)
                except Exception:
                    return datetime.now()
            return val or datetime.now()
        password_entries = [
            PasswordEntry.from_dict(entry_data) 
            for entry_data in data.get("password_entries", [])
        ]
        
        return cls(
            id=data.get("id", str(uuid.uuid4())),
            name=data.get("name", ""),
            vault_type=VaultType(data.get("vault_type", VaultType.PERSONAL.value)),
            description=data.get("description"),
            created_at=parse_dt(data.get("created_at")),
            updated_at=parse_dt(data.get("updated_at")),
            user_id=data.get("user_id", ""),
            is_active=data.get("is_active", True),
            password_entries=password_entries,
            has_vault_password=data.get("has_vault_password", False),
            vault_auth_method=data.get("vault_auth_method"),
            vault_password_hash=data.get("vault_password_hash")
        )


class VaultManager:
    """
    Manages multiple vaults for a user.
    
    Provides high-level operations for vault management including creation,
    deletion, and organization of vaults.
    """
    
    def __init__(self, user_id: str):
        self.user_id = user_id
        self.vaults: Dict[str, Vault] = {}
    
    def create_vault(self, name: str, vault_type: VaultType = VaultType.PERSONAL, 
                    description: Optional[str] = None) -> Vault:
        """Create a new vault."""
        vault = Vault(
            name=name,
            vault_type=vault_type,
            description=description,
            user_id=self.user_id
        )
        
        self.vaults[vault.id] = vault
        return vault
    
    def delete_vault(self, vault_id: str) -> bool:
        """Delete a vault permanently."""
        if vault_id in self.vaults:
            del self.vaults[vault_id]
            return True
        return False
    
    def deactivate_vault(self, vault_id: str) -> bool:
        """Deactivate a vault (soft delete)."""
        if vault_id in self.vaults:
            self.vaults[vault_id].deactivate_vault()
            return True
        return False
    
    def get_vault(self, vault_id: str) -> Optional[Vault]:
        """Get a specific vault by ID."""
        return self.vaults.get(vault_id)
    
    def get_active_vaults(self) -> List[Vault]:
        """Get all active vaults."""
        return [vault for vault in self.vaults.values() if vault.is_active]
    
    def get_vaults_by_type(self, vault_type: VaultType) -> List[Vault]:
        """Get all vaults of a specific type."""
        return [vault for vault in self.vaults.values() 
                if vault.vault_type == vault_type and vault.is_active]
    
    def search_across_vaults(self, query: str) -> Dict[str, List[PasswordEntry]]:
        """Search for passwords across all active vaults."""
        results = {}
        for vault in self.get_active_vaults():
            vault_results = vault.search_passwords(query)
            if vault_results:
                results[vault.name] = vault_results
        return results
    
    def get_total_password_count(self) -> int:
        """Get total number of passwords across all active vaults."""
        return sum(vault.get_password_count() for vault in self.get_active_vaults())
    
    def load_vaults(self, vault_data: List[Dict[str, Any]]) -> None:
        """Load vaults from dictionary data (typically from database)."""
        self.vaults = {}
        for data in vault_data:
            vault = Vault.from_dict(data)
            self.vaults[vault.id] = vault
    
    def get_all_vaults_data(self) -> List[Dict[str, Any]]:
        """Get all vaults as dictionary data for database storage."""
        return [vault.to_dict() for vault in self.vaults.values()]
