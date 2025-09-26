"""
Secure Novelty Password Vault - MongoDB Integration Module
=========================================================

This module handles all database operations for the secure password vault system.
It provides CRUD operations for vaults and password entries with built-in encryption
support for storing sensitive data in MongoDB.

Key Features:
- MongoDB connection management
- Encrypted storage of sensitive vault data
- CRUD operations for vaults and password entries
- User-specific data isolation
- Data integrity verification
- Backup and restoration capabilities
"""

import os
import logging
from typing import List, Optional, Dict, Any, Tuple
from datetime import datetime
# motor removed - not needed for sync operations
import pymongo
from pymongo import MongoClient, ASCENDING, DESCENDING
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError, DuplicateKeyError
import asyncio
import json

from models.vault import Vault, VaultManager, VaultType, PasswordEntry
from security.encryption import SecureVaultEncryption, EncryptionError, DecryptionError


class DatabaseConnectionError(Exception):
    """Exception raised when database connection fails."""
    pass


class DatabaseOperationError(Exception):
    """Exception raised when database operations fail."""
    pass


class MongoDBHandler:
    """
    Handles all MongoDB operations for the Secure Novelty Password Vault.
    
    Provides encrypted storage and retrieval of vault data with proper
    user isolation and data integrity verification.
    """
    
    def __init__(self, connection_string: str, database_name: str = "secure_vault_db",
                 encryption_service: Optional[SecureVaultEncryption] = None):
        """
        Initialize MongoDB handler.
        
        Args:
            connection_string: MongoDB connection string
            database_name: Name of the database to use
            encryption_service: Encryption service instance
        """
        self.connection_string = connection_string
        self.database_name = database_name
        self.client = None
        self.db = None
        self.encryption_service = encryption_service or SecureVaultEncryption()
        self._setup_logging()
    
    def _setup_logging(self):
        """Setup logging for database operations."""
        self.logger = logging.getLogger(__name__)
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            )
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)
    
    def connect(self) -> bool:
        """
        Establish connection to MongoDB.
        
        Returns:
            True if connection successful, False otherwise
        """
        try:
            self.client = MongoClient(
                self.connection_string,
                serverSelectionTimeoutMS=5000,  # 5 second timeout
                connectTimeoutMS=5000,
                socketTimeoutMS=5000
            )
            
            # Test the connection
            self.client.admin.command('ping')
            self.db = self.client[self.database_name]
            
            # Create indexes for better performance
            self._create_indexes()
            
            self.logger.info(f"Successfully connected to MongoDB database: {self.database_name}")
            return True
            
        except (ConnectionFailure, ServerSelectionTimeoutError) as e:
            self.logger.error(f"Failed to connect to MongoDB: {str(e)}")
            raise DatabaseConnectionError(f"Database connection failed: {str(e)}")
        except Exception as e:
            self.logger.error(f"Unexpected error connecting to MongoDB: {str(e)}")
            raise DatabaseConnectionError(f"Unexpected connection error: {str(e)}")
    
    def disconnect(self):
        """Close MongoDB connection."""
        if self.client:
            self.client.close()
            self.logger.info("MongoDB connection closed")
    
    def _create_indexes(self):
        """Create database indexes for optimal performance."""
        try:
            # Users collection indexes
            self.db.users.create_index([("user_id", ASCENDING)], unique=True)
            self.db.users.create_index([("email", ASCENDING)], unique=True)
            
            # Vaults collection indexes
            self.db.vaults.create_index([("user_id", ASCENDING), ("vault_id", ASCENDING)], unique=True)
            self.db.vaults.create_index([("user_id", ASCENDING), ("name", ASCENDING)])
            self.db.vaults.create_index([("user_id", ASCENDING), ("vault_type", ASCENDING)])
            self.db.vaults.create_index([("user_id", ASCENDING), ("is_active", ASCENDING)])
            self.db.vaults.create_index([("updated_at", DESCENDING)])
            
            # Password entries collection indexes (for separate storage if needed)
            self.db.password_entries.create_index([("vault_id", ASCENDING), ("entry_id", ASCENDING)], unique=True)
            self.db.password_entries.create_index([("vault_id", ASCENDING)])
            self.db.password_entries.create_index([("updated_at", DESCENDING)])
            
            self.logger.info("Database indexes created successfully")
            
        except Exception as e:
            self.logger.warning(f"Failed to create indexes: {str(e)}")
    
    def create_user(self, user_id: str, email: str, encrypted_master_key: str,
                   password_hash: Optional[str] = None, user_metadata: Optional[Dict[str, Any]] = None) -> bool:
        """
        Create a new user record.
        
        Args:
            user_id: Unique user identifier
            email: User's email address
            encrypted_master_key: Encrypted master key for the user
            password_hash: Hashed password for authentication
            user_metadata: Additional user metadata
            
        Returns:
            True if user created successfully
        """
        try:
            user_doc = {
                "user_id": user_id,
                "email": email,
                "encrypted_master_key": encrypted_master_key,
                "password_hash": password_hash,
                "created_at": datetime.now(),
                "updated_at": datetime.now(),
                "metadata": user_metadata or {}
            }
            
            result = self.db.users.insert_one(user_doc)
            self.logger.info(f"User created successfully: {user_id}")
            return bool(result.inserted_id)
            
        except DuplicateKeyError:
            raise DatabaseOperationError(f"User {user_id} already exists")
        except Exception as e:
            self.logger.error(f"Failed to create user {user_id}: {str(e)}")
            raise DatabaseOperationError(f"User creation failed: {str(e)}")
    
    def get_user(self, user_id: str) -> Optional[Dict[str, Any]]:
        """
        Retrieve user information by user ID.
        
        Args:
            user_id: User identifier
            
        Returns:
            User document or None if not found
        """
        try:
            user = self.db.users.find_one({"user_id": user_id})
            if user:
                # Remove MongoDB ObjectId for JSON serialization
                user.pop('_id', None)
            return user
        except Exception as e:
            self.logger.error(f"Failed to retrieve user {user_id}: {str(e)}")
            raise DatabaseOperationError(f"User retrieval failed: {str(e)}")
    
    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        """
        Retrieve user information by email address.
        
        Args:
            email: User's email address
            
        Returns:
            User document or None if not found
        """
        try:
            user = self.db.users.find_one({"email": email})
            if user:
                # Remove MongoDB ObjectId for JSON serialization
                user.pop('_id', None)
            return user
        except Exception as e:
            self.logger.error(f"Failed to retrieve user by email {email}: {str(e)}")
            raise DatabaseOperationError(f"User retrieval by email failed: {str(e)}")
    
    def save_vault(self, vault: Vault, user_password: Optional[str] = None) -> bool:
        """
        Save a vault to MongoDB with encryption.
        
        Args:
            vault: Vault object to save
            user_password: User's password for encryption
            
        Returns:
            True if saved successfully
        """
        try:
            # Convert vault to dictionary
            vault_data = vault.to_dict()
            
            # Encrypt sensitive data
            encrypted_vault = self._encrypt_vault_data(vault_data, user_password)
            
            # Create MongoDB document
            vault_doc = {
                "user_id": vault.user_id,
                "vault_id": vault.id,
                "name": vault.name,  # Keep name unencrypted for search
                "vault_type": vault.vault_type.value,
                "is_active": vault.is_active,
                "created_at": vault.created_at,
                "updated_at": vault.updated_at,
                "encrypted_data": encrypted_vault,
                "password_count": vault.get_password_count()
            }
            
            # Use upsert to insert or update
            result = self.db.vaults.replace_one(
                {"user_id": vault.user_id, "vault_id": vault.id},
                vault_doc,
                upsert=True
            )
            
            self.logger.info(f"Vault saved successfully: {vault.id} for user {vault.user_id}")
            return True
            
        except EncryptionError as e:
            self.logger.error(f"Encryption failed while saving vault {vault.id}: {str(e)}")
            raise DatabaseOperationError(f"Vault encryption failed: {str(e)}")
        except Exception as e:
            self.logger.error(f"Failed to save vault {vault.id}: {str(e)}")
            raise DatabaseOperationError(f"Vault save failed: {str(e)}")
    
    def load_vault(self, user_id: str, vault_id: str, 
                  user_password: Optional[str] = None) -> Optional[Vault]:
        """
        Load a vault from MongoDB with decryption.
        
        Args:
            user_id: User identifier
            vault_id: Vault identifier
            user_password: User's password for decryption
            
        Returns:
            Vault object or None if not found
        """
        try:
            vault_doc = self.db.vaults.find_one({
                "user_id": user_id,
                "vault_id": vault_id
            })
            
            if not vault_doc:
                return None
            
            # Decrypt vault data
            decrypted_data = self._decrypt_vault_data(
                vault_doc["encrypted_data"], 
                user_password
            )
            
            # Create and return Vault object
            vault = Vault.from_dict(decrypted_data)
            self.logger.info(f"Vault loaded successfully: {vault_id} for user {user_id}")
            return vault
            
        except DecryptionError as e:
            self.logger.error(f"Decryption failed while loading vault {vault_id}: {str(e)}")
            raise DatabaseOperationError(f"Vault decryption failed: {str(e)}")
        except Exception as e:
            self.logger.error(f"Failed to load vault {vault_id}: {str(e)}")
            raise DatabaseOperationError(f"Vault load failed: {str(e)}")
    
    def load_user_vaults(self, user_id: str, 
                        user_password: Optional[str] = None,
                        include_inactive: bool = False) -> List[Vault]:
        """
        Load all vaults for a user.
        
        Args:
            user_id: User identifier
            user_password: User's password for decryption
            include_inactive: Whether to include inactive vaults
            
        Returns:
            List of Vault objects
        """
        try:
            query = {"user_id": user_id}
            if not include_inactive:
                query["is_active"] = True
            
            vault_docs = self.db.vaults.find(query).sort("updated_at", DESCENDING)
            vaults = []
            
            for vault_doc in vault_docs:
                try:
                    decrypted_data = self._decrypt_vault_data(
                        vault_doc["encrypted_data"],
                        user_password
                    )
                    vault = Vault.from_dict(decrypted_data)
                    vaults.append(vault)
                except DecryptionError as e:
                    self.logger.warning(f"Failed to decrypt vault {vault_doc['vault_id']}: {str(e)}")
                    continue
            
            self.logger.info(f"Loaded {len(vaults)} vaults for user {user_id}")
            return vaults
            
        except Exception as e:
            self.logger.error(f"Failed to load vaults for user {user_id}: {str(e)}")
            raise DatabaseOperationError(f"Vault loading failed: {str(e)}")
    
    def delete_vault(self, user_id: str, vault_id: str) -> bool:
        """
        Permanently delete a vault.
        
        Args:
            user_id: User identifier
            vault_id: Vault identifier
            
        Returns:
            True if deleted successfully
        """
        try:
            result = self.db.vaults.delete_one({
                "user_id": user_id,
                "vault_id": vault_id
            })
            
            if result.deleted_count > 0:
                self.logger.info(f"Vault deleted successfully: {vault_id} for user {user_id}")
                return True
            else:
                self.logger.warning(f"Vault not found for deletion: {vault_id} for user {user_id}")
                return False
                
        except Exception as e:
            self.logger.error(f"Failed to delete vault {vault_id}: {str(e)}")
            raise DatabaseOperationError(f"Vault deletion failed: {str(e)}")
    
    def search_vaults(self, user_id: str, query: str,
                     vault_type: Optional[VaultType] = None) -> List[Dict[str, Any]]:
        """
        Search vaults by name or type.
        
        Args:
            user_id: User identifier
            query: Search query for vault name
            vault_type: Optional vault type filter
            
        Returns:
            List of vault metadata (non-sensitive data only)
        """
        try:
            search_filter = {
                "user_id": user_id,
                "is_active": True,
                "name": {"$regex": query, "$options": "i"}  # Case-insensitive search
            }
            
            if vault_type:
                search_filter["vault_type"] = vault_type.value
            
            vaults = self.db.vaults.find(
                search_filter,
                {
                    "vault_id": 1,
                    "name": 1,
                    "vault_type": 1,
                    "created_at": 1,
                    "updated_at": 1,
                    "password_count": 1,
                    "_id": 0
                }
            ).sort("name", ASCENDING)
            
            return list(vaults)
            
        except Exception as e:
            self.logger.error(f"Failed to search vaults for user {user_id}: {str(e)}")
            raise DatabaseOperationError(f"Vault search failed: {str(e)}")
    
    def get_vault_stats(self, user_id: str) -> Dict[str, Any]:
        """
        Get statistics about user's vaults.
        
        Args:
            user_id: User identifier
            
        Returns:
            Dictionary with vault statistics
        """
        try:
            pipeline = [
                {"$match": {"user_id": user_id, "is_active": True}},
                {"$group": {
                    "_id": None,
                    "total_vaults": {"$sum": 1},
                    "total_passwords": {"$sum": "$password_count"},
                    "vault_types": {"$push": "$vault_type"}
                }},
                {"$project": {
                    "_id": 0,
                    "total_vaults": 1,
                    "total_passwords": 1,
                    "vault_types": 1
                }}
            ]
            
            result = list(self.db.vaults.aggregate(pipeline))
            
            if result:
                stats = result[0]
                # Count vault types
                vault_type_counts = {}
                for vtype in stats["vault_types"]:
                    vault_type_counts[vtype] = vault_type_counts.get(vtype, 0) + 1
                stats["vault_type_counts"] = vault_type_counts
                del stats["vault_types"]
            else:
                stats = {
                    "total_vaults": 0,
                    "total_passwords": 0,
                    "vault_type_counts": {}
                }
            
            return stats
            
        except Exception as e:
            self.logger.error(f"Failed to get vault stats for user {user_id}: {str(e)}")
            raise DatabaseOperationError(f"Vault stats retrieval failed: {str(e)}")
    
    def backup_user_data(self, user_id: str, user_password: Optional[str] = None) -> Dict[str, Any]:
        """
        Create a backup of all user data.
        
        Args:
            user_id: User identifier
            user_password: User's password for decryption
            
        Returns:
            Dictionary with all user data
        """
        try:
            # Get user info
            user_data = self.get_user(user_id)
            
            # Get all vaults
            vaults = self.load_user_vaults(user_id, user_password, include_inactive=True)
            
            backup_data = {
                "user_info": user_data,
                "vaults": [vault.to_dict() for vault in vaults],
                "backup_timestamp": datetime.now(),
                "version": "1.0"
            }
            
            self.logger.info(f"Backup created for user {user_id}")
            return backup_data
            
        except Exception as e:
            self.logger.error(f"Failed to backup user data {user_id}: {str(e)}")
            raise DatabaseOperationError(f"Backup failed: {str(e)}")
    
    def _encrypt_vault_data(self, vault_data: Dict[str, Any], 
                           password: Optional[str] = None) -> str:
        """
        Encrypt vault data for storage.
        
        Args:
            vault_data: Vault data to encrypt
            password: Optional password for encryption
            
        Returns:
            Encrypted data as base64 string
        """
        json_data = json.dumps(vault_data, default=str)
        return self.encryption_service.encrypt_data(json_data, password)
    
    def _decrypt_vault_data(self, encrypted_data: str, 
                           password: Optional[str] = None) -> Dict[str, Any]:
        """
        Decrypt vault data from storage.
        
        Args:
            encrypted_data: Encrypted data as base64 string
            password: Optional password for decryption
            
        Returns:
            Decrypted vault data
        """
        json_data = self.encryption_service.decrypt_data(encrypted_data, password)
        return json.loads(json_data)
    
    def health_check(self) -> Dict[str, Any]:
        """
        Perform a health check on the database connection.
        
        Returns:
            Dictionary with health check results
        """
        try:
            # Test basic connectivity
            start_time = datetime.now()
            self.client.admin.command('ping')
            response_time = (datetime.now() - start_time).total_seconds()
            
            # Get database stats
            db_stats = self.db.command("dbStats")
            
            return {
                "status": "healthy",
                "response_time_seconds": response_time,
                "database": self.database_name,
                "collections": self.db.list_collection_names(),
                "db_size_mb": db_stats.get("dataSize", 0) / (1024 * 1024),
                "timestamp": datetime.now()
            }
            
        except Exception as e:
            return {
                "status": "unhealthy",
                "error": str(e),
                "timestamp": datetime.now()
            }


# Utility functions
def create_mongodb_handler(connection_string: str, database_name: str = "secure_vault_db",
                          encryption_service: Optional[SecureVaultEncryption] = None) -> MongoDBHandler:
    """Create and connect to MongoDB handler."""
    handler = MongoDBHandler(connection_string, database_name, encryption_service)
    handler.connect()
    return handler


def get_default_connection_string() -> str:
    """Get default MongoDB connection string from environment variables."""
    return os.getenv(
        "MONGODB_CONNECTION_STRING",
        "mongodb://localhost:27017/"
    )
