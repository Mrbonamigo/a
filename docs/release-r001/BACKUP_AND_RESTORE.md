# Backup and restore

`install/Backup-AIPC-Data.ps1` copies the installed `data` directory to a timestamped G: destination and writes a checksum receipt. `install/Restore-AIPC-Data.ps1` validates that receipt before replacing installed data through a staging directory.

Stop active Workbench and Node processes before backup, upgrade, rollback, or restore. Keep the rollback directory until the upgraded installation and its durable data have been accepted by the operator.
