"""
Bug Bounty Agent - Auth & Profile Management
Handles authentication tokens, custom attack profiles, and favorite targets.
"""

import json
import os
from pathlib import Path
from typing import Optional, Dict, List
from datetime import datetime

# Configuration directory
CONFIG_DIR = Path.home() / ".bugbounty_agent"
CONFIG_DIR.mkdir(parents=True, exist_ok=True)

AUTH_FILE = CONFIG_DIR / "auth.json"
PROFILES_FILE = CONFIG_DIR / "profiles.json"
FAVORITES_FILE = CONFIG_DIR / "favorites.json"


def load_auth(target: Optional[str] = None) -> Dict:
    """
    Load authentication data for a specific target or all targets.
    
    Args:
        target: Optional target domain to filter auth data
        
    Returns:
        Dictionary with auth information
    """
    if not AUTH_FILE.exists():
        return {}
    
    try:
        with open(AUTH_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        if target:
            return data.get(target, {})
        return data
    except Exception:
        return {}


def save_auth(target: str, auth_data: Dict) -> bool:
    """
    Save authentication data for a target.
    
    Args:
        target: Target domain
        auth_data: Authentication data (cookies, headers, tokens)
        
    Returns:
        True if saved successfully
    """
    # Load existing data
    all_auth = load_auth()
    
    # Update with new data
    all_auth[target] = {
        **all_auth.get(target, {}),
        **auth_data,
        "updated_at": datetime.now().isoformat()
    }
    
    try:
        with open(AUTH_FILE, 'w', encoding='utf-8') as f:
            json.dump(all_auth, f, indent=2)
        return True
    except Exception:
        return False


def load_auth_from_file(filepath: str) -> Optional[Dict]:
    """
    Load authentication from a text file.
    File format: one cookie/header per line in format "Name: Value"
    
    Args:
        filepath: Path to auth file
        
    Returns:
        Dictionary of headers/cookies or None if error
    """
    try:
        path = Path(filepath)
        if not path.exists():
            return None
        
        auth_data = {"cookies": {}, "headers": {}}
        
        with open(path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                
                if ':' in line:
                    name, value = line.split(':', 1)
                    name = name.strip()
                    value = value.strip()
                    
                    # Detect cookie vs header
                    if name.lower() == 'cookie':
                        # Parse cookie string
                        for cookie_part in value.split(';'):
                            if '=' in cookie_part:
                                c_name, c_value = cookie_part.split('=', 1)
                                auth_data["cookies"][c_name.strip()] = c_value.strip()
                    else:
                        auth_data["headers"][name] = value
        
        return auth_data
    except Exception:
        return None


def save_profile(name: str, profile_data: Dict) -> bool:
    """
    Save a custom attack profile.
    
    Args:
        name: Profile name
        profile_data: Profile configuration
        
    Returns:
        True if saved successfully
    """
    # Load existing profiles
    profiles = {}
    if PROFILES_FILE.exists():
        try:
            with open(PROFILES_FILE, 'r', encoding='utf-8') as f:
                profiles = json.load(f)
        except Exception:
            pass
    
    # Save new profile
    profiles[name] = {
        **profile_data,
        "created_at": datetime.now().isoformat()
    }
    
    try:
        with open(PROFILES_FILE, 'w', encoding='utf-8') as f:
            json.dump(profiles, f, indent=2)
        return True
    except Exception:
        return False


def load_profile(name: str) -> Optional[Dict]:
    """
    Load a saved profile by name.
    
    Args:
        name: Profile name
        
    Returns:
        Profile data or None if not found
    """
    if not PROFILES_FILE.exists():
        return None
    
    try:
        with open(PROFILES_FILE, 'r', encoding='utf-8') as f:
            profiles = json.load(f)
        return profiles.get(name)
    except Exception:
        return None


def list_profiles() -> List[str]:
    """List all saved profile names."""
    if not PROFILES_FILE.exists():
        return []
    
    try:
        with open(PROFILES_FILE, 'r', encoding='utf-8') as f:
            profiles = json.load(f)
        return list(profiles.keys())
    except Exception:
        return []


def add_favorite(target: str, notes: str = "") -> bool:
    """
    Add a target to favorites.
    
    Args:
        target: Target domain/URL
        notes: Optional notes about the target
        
    Returns:
        True if added successfully
    """
    favorites = []
    if FAVORITES_FILE.exists():
        try:
            with open(FAVORITES_FILE, 'r', encoding='utf-8') as f:
                favorites = json.load(f)
        except Exception:
            pass
    
    # Check if already exists
    for fav in favorites:
        if fav.get('target') == target:
            return False
    
    favorites.append({
        "target": target,
        "notes": notes,
        "added_at": datetime.now().isoformat()
    })
    
    try:
        with open(FAVORITES_FILE, 'w', encoding='utf-8') as f:
            json.dump(favorites, f, indent=2)
        return True
    except Exception:
        return False


def list_favorites() -> List[Dict]:
    """List all favorite targets."""
    if not FAVORITES_FILE.exists():
        return []
    
    try:
        with open(FAVORITES_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return []


def remove_favorite(target: str) -> bool:
    """Remove a target from favorites."""
    if not FAVORITES_FILE.exists():
        return False
    
    try:
        with open(FAVORITES_FILE, 'r', encoding='utf-8') as f:
            favorites = json.load(f)
        
        favorites = [f for f in favorites if f.get('target') != target]
        
        with open(FAVORITES_FILE, 'w', encoding='utf-8') as f:
            json.dump(favorites, f, indent=2)
        return True
    except Exception:
        return False


def get_default_profile() -> Dict:
    """Get default scan profile settings."""
    return {
        "rps": 2.0,
        "timeout": 10,
        "phases": ["discover", "recon", "probe", "deep", "advanced"],
        "attack_types": ["xss", "sqli", "lfi", "ssrf", "idor", "csrf", "cors"],
        "skip_blind": False,
        "max_pages": 100,
        "wordlist": "default"
    }


def get_stealth_profile() -> Dict:
    """Get stealth scan profile settings."""
    return {
        "rps": 0.5,
        "timeout": 15,
        "phases": ["discover", "recon", "probe"],
        "attack_types": ["xss", "sqli", "idor"],
        "skip_blind": True,
        "max_pages": 50,
        "wordlist": "small"
    }


def get_aggressive_profile() -> Dict:
    """Get aggressive scan profile settings."""
    return {
        "rps": 10.0,
        "timeout": 5,
        "phases": ["discover", "recon", "probe", "deep", "advanced", "blind", "chain"],
        "attack_types": ["all"],
        "skip_blind": False,
        "max_pages": 500,
        "wordlist": "large"
    }
