#!/bin/bash
# BBRAH Backup Script
# Automatically backs up scan results, workspaces, and configs

BACKUP_DIR="$HOME/bbrah_backups"
DATE=$(date +%Y%m%d_%H%M%S)
WORKSPACE_DIR="/workspace/bbrah_workspaces"
REPORTS_DIR="/workspace/bbrah_reports"
CONFIG_DIR="$HOME/.config/bbrah"

echo "🔄 BBRAH Backup Started"
echo "========================"

# Create backup directory
mkdir -p "$BACKUP_DIR/$DATE"

# Backup workspaces
if [ -d "$WORKSPACE_DIR" ]; then
    echo "📁 Backing up workspaces..."
    cp -r "$WORKSPACE_DIR" "$BACKUP_DIR/$DATE/"
fi

# Backup reports
if [ -d "$REPORTS_DIR" ]; then
    echo "📊 Backing up reports..."
    cp -r "$REPORTS_DIR" "$BACKUP_DIR/$DATE/"
fi

# Backup config
if [ -d "$CONFIG_DIR" ]; then
    echo "⚙️  Backing up configuration..."
    cp -r "$CONFIG_DIR" "$BACKUP_DIR/$DATE/"
fi

# Compress backup
echo "📦 Compressing backup..."
cd "$BACKUP_DIR"
tar -czf "bbrah_backup_$DATE.tar.gz" "$DATE"
rm -rf "$DATE"

echo "✅ Backup complete: $BACKUP_DIR/bbrah_backup_$DATE.tar.gz"
echo ""
echo "To restore:"
echo "  tar -xzf bbrah_backup_$DATE.tar.gz"
echo "  cp -r $DATE/* /workspace/"
