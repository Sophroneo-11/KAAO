package com.kaao.security.data.local.db

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        ThreatSignatureEntity::class,
        ScanHistoryEntity::class,
        WhitelistEntryEntity::class,
        DnsBlockRuleEntity::class,
        DnsQueryLogEntity::class,
        CloudReputationCacheEntity::class,
        GameProfileEntity::class,
        QuarantineItemEntity::class
    ],
    version = 2,
    exportSchema = false
)
abstract class KaaoDatabase : RoomDatabase() {
    abstract fun threatSignatureDao(): ThreatSignatureDao
    abstract fun scanHistoryDao(): ScanHistoryDao
    abstract fun whitelistDao(): WhitelistDao
    abstract fun dnsBlockRuleDao(): DnsBlockRuleDao
    abstract fun dnsQueryLogDao(): DnsQueryLogDao
    abstract fun cloudReputationCacheDao(): CloudReputationCacheDao
    abstract fun gameProfileDao(): GameProfileDao
    abstract fun quarantineDao(): QuarantineDao

    companion object {
        const val DATABASE_NAME = "kaao_threat_vault.db"

        /**
         * Preserves all v1.0 / v1.1 user data (DNS rules, whitelists, scan history, game profiles)
         * when upgrading to v1.2+ with Quarantine Vault support.
         */
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `quarantine_items` (
                        `id` TEXT NOT NULL,
                        `itemType` TEXT NOT NULL,
                        `title` TEXT NOT NULL,
                        `packageName` TEXT,
                        `originalPath` TEXT,
                        `containerFileName` TEXT,
                        `sha256` TEXT NOT NULL,
                        `family` TEXT NOT NULL,
                        `severity` INTEGER NOT NULL,
                        `sizeBytes` INTEGER NOT NULL,
                        `reasonSummary` TEXT NOT NULL,
                        `quarantinedAtMillis` INTEGER NOT NULL,
                        PRIMARY KEY(`id`)
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_quarantine_items_sha256` ON `quarantine_items` (`sha256`)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_quarantine_items_quarantinedAtMillis` ON `quarantine_items` (`quarantinedAtMillis`)"
                )
            }
        }
    }
}
