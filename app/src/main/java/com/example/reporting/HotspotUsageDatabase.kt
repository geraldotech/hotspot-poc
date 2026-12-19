package com.example.reporting

import android.content.Context
import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.Transaction
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Entity(
  tableName = "daily_client_usage",
  primaryKeys = ["date_yyyy_mm_dd", "mac"],
)
data class DailyClientUsageEntity(
  @ColumnInfo(name = "date_yyyy_mm_dd") val dateYyyyMmDd: String,
  @ColumnInfo(name = "mac") val mac: String,
  @ColumnInfo(name = "total_bytes") val totalBytes: Long,
  @ColumnInfo(name = "cellular_bytes") val cellularBytes: Long,
  @ColumnInfo(name = "wifi_sharing_bytes") val wifiSharingBytes: Long,
  @ColumnInfo(name = "unattributed_bytes", defaultValue = "0") val unattributedBytes: Long = 0L,
  @ColumnInfo(name = "updated_at_ms") val updatedAtMs: Long,
)

@Entity(tableName = "client_usage_events")
data class ClientUsageEventEntity(
  @PrimaryKey(autoGenerate = true) val id: Long = 0L,
  @ColumnInfo(name = "mac") val mac: String,
  @ColumnInfo(name = "event_type") val eventType: String,
  @ColumnInfo(name = "delta_bytes") val deltaBytes: Long?,
  @ColumnInfo(name = "upstream_mode") val upstreamMode: String,
  @ColumnInfo(name = "note") val note: String,
  @ColumnInfo(name = "timestamp_ms") val timestampMs: Long,
)

@Entity(tableName = "usage_accounting_checkpoints")
data class UsageAccountingCheckpointEntity(
  @PrimaryKey @ColumnInfo(name = "mac") val mac: String,
  @ColumnInfo(name = "last_raw_counter_bytes") val lastRawCounterBytes: Long,
  @ColumnInfo(name = "last_observed_at_ms") val lastObservedAtMs: Long,
  @ColumnInfo(name = "last_upstream_mode", defaultValue = "") val lastUpstreamMode: String = "",
  @ColumnInfo(name = "counter_source", defaultValue = "") val counterSource: String = "",
  @ColumnInfo(name = "epoch_id", defaultValue = "") val epochId: String = "",
  @ColumnInfo(name = "last_confirmed_reset_at_ms") val lastConfirmedResetAtMs: Long? = null,
)

data class DailySummaryBucket(
  @ColumnInfo(name = "date_yyyy_mm_dd") val dateYyyyMmDd: String,
  @ColumnInfo(name = "total_bytes") val totalBytes: Long,
  @ColumnInfo(name = "cellular_bytes") val cellularBytes: Long,
  @ColumnInfo(name = "wifi_sharing_bytes") val wifiSharingBytes: Long,
  @ColumnInfo(name = "unattributed_bytes") val unattributedBytes: Long,
)

data class ClientRangeTotalBucket(
  @ColumnInfo(name = "mac") val mac: String,
  @ColumnInfo(name = "total_bytes") val totalBytes: Long,
  @ColumnInfo(name = "cellular_bytes") val cellularBytes: Long,
  @ColumnInfo(name = "wifi_sharing_bytes") val wifiSharingBytes: Long,
  @ColumnInfo(name = "unattributed_bytes") val unattributedBytes: Long,
)

@Dao
interface UsageReportDao {
  @Query("SELECT * FROM usage_accounting_checkpoints WHERE mac = :mac LIMIT 1")
  suspend fun getCheckpoint(mac: String): UsageAccountingCheckpointEntity?

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun upsertCheckpoint(checkpoint: UsageAccountingCheckpointEntity)

  @Query("SELECT * FROM daily_client_usage WHERE date_yyyy_mm_dd = :date AND mac = :mac LIMIT 1")
  suspend fun getDailyUsageRow(date: String, mac: String): DailyClientUsageEntity?

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun upsertDailyUsage(row: DailyClientUsageEntity)

  @Transaction
  suspend fun addDailyUsageDelta(
    date: String,
    mac: String,
    deltaTotalBytes: Long,
    deltaCellularBytes: Long,
    deltaWifiSharingBytes: Long,
    deltaUnattributedBytes: Long = 0L,
    nowMs: Long,
  ) {
    val existing = getDailyUsageRow(date, mac)
    val next =
      if (existing == null) {
        DailyClientUsageEntity(
          dateYyyyMmDd = date,
          mac = mac,
          totalBytes = deltaTotalBytes.coerceAtLeast(0L),
          cellularBytes = deltaCellularBytes.coerceAtLeast(0L),
          wifiSharingBytes = deltaWifiSharingBytes.coerceAtLeast(0L),
          unattributedBytes = deltaUnattributedBytes.coerceAtLeast(0L),
          updatedAtMs = nowMs,
        )
      } else {
        existing.copy(
          totalBytes = existing.totalBytes + deltaTotalBytes.coerceAtLeast(0L),
          cellularBytes = existing.cellularBytes + deltaCellularBytes.coerceAtLeast(0L),
          wifiSharingBytes = existing.wifiSharingBytes + deltaWifiSharingBytes.coerceAtLeast(0L),
          unattributedBytes = existing.unattributedBytes + deltaUnattributedBytes.coerceAtLeast(0L),
          updatedAtMs = nowMs,
        )
      }
    upsertDailyUsage(next)
  }

  @Insert
  suspend fun insertEvent(event: ClientUsageEventEntity)

  @Query(
    "SELECT * FROM daily_client_usage " +
      "WHERE mac = :mac AND date_yyyy_mm_dd >= :fromDate AND date_yyyy_mm_dd <= :toDate " +
      "ORDER BY date_yyyy_mm_dd ASC"
  )
  suspend fun queryClientDailyRange(
    mac: String,
    fromDate: String,
    toDate: String,
  ): List<DailyClientUsageEntity>

  @Query(
    "SELECT * FROM client_usage_events " +
      "WHERE mac = :mac AND timestamp_ms >= :fromMs AND timestamp_ms <= :toMs " +
      "ORDER BY timestamp_ms DESC LIMIT 200"
  )
  suspend fun queryClientEventsRange(
    mac: String,
    fromMs: Long,
    toMs: Long,
  ): List<ClientUsageEventEntity>

  @Query(
    "SELECT * FROM client_usage_events " +
      "WHERE timestamp_ms >= :fromMs AND timestamp_ms <= :toMs " +
      "ORDER BY timestamp_ms DESC LIMIT 400"
  )
  suspend fun queryEventsInRange(fromMs: Long, toMs: Long): List<ClientUsageEventEntity>

  @Query(
    "SELECT date_yyyy_mm_dd, SUM(total_bytes) AS total_bytes, " +
      "SUM(cellular_bytes) AS cellular_bytes, SUM(wifi_sharing_bytes) AS wifi_sharing_bytes, " +
      "SUM(unattributed_bytes) AS unattributed_bytes " +
      "FROM daily_client_usage " +
      "WHERE date_yyyy_mm_dd >= :fromDate AND date_yyyy_mm_dd <= :toDate " +
      "GROUP BY date_yyyy_mm_dd ORDER BY date_yyyy_mm_dd ASC"
  )
  suspend fun querySummaryDailyTotals(fromDate: String, toDate: String): List<DailySummaryBucket>

  @Query(
    "SELECT mac, SUM(total_bytes) AS total_bytes, " +
      "SUM(cellular_bytes) AS cellular_bytes, SUM(wifi_sharing_bytes) AS wifi_sharing_bytes, " +
      "SUM(unattributed_bytes) AS unattributed_bytes " +
      "FROM daily_client_usage " +
      "WHERE date_yyyy_mm_dd >= :fromDate AND date_yyyy_mm_dd <= :toDate " +
      "GROUP BY mac ORDER BY total_bytes DESC"
  )
  suspend fun querySummaryByClient(fromDate: String, toDate: String): List<ClientRangeTotalBucket>

  @Query("DELETE FROM daily_client_usage")
  suspend fun clearDailyUsage()

  @Query("DELETE FROM client_usage_events")
  suspend fun clearEvents()

  @Query("DELETE FROM usage_accounting_checkpoints")
  suspend fun clearCheckpoints()
}

@Database(
  entities = [
    DailyClientUsageEntity::class,
    ClientUsageEventEntity::class,
    UsageAccountingCheckpointEntity::class,
  ],
  version = 2,
  exportSchema = false,
)
abstract class HotspotUsageDatabase : RoomDatabase() {
  abstract fun usageReportDao(): UsageReportDao

  companion object {
    val MIGRATION_1_2: Migration =
      object : Migration(1, 2) {
        override fun migrate(db: SupportSQLiteDatabase) {
          db.execSQL(
            "ALTER TABLE daily_client_usage ADD COLUMN unattributed_bytes INTEGER NOT NULL DEFAULT 0"
          )
          db.execSQL(
            "ALTER TABLE usage_accounting_checkpoints ADD COLUMN last_upstream_mode TEXT NOT NULL DEFAULT ''"
          )
          db.execSQL(
            "ALTER TABLE usage_accounting_checkpoints ADD COLUMN counter_source TEXT NOT NULL DEFAULT ''"
          )
          db.execSQL(
            "ALTER TABLE usage_accounting_checkpoints ADD COLUMN epoch_id TEXT NOT NULL DEFAULT ''"
          )
          db.execSQL(
            "ALTER TABLE usage_accounting_checkpoints ADD COLUMN last_confirmed_reset_at_ms INTEGER"
          )
        }
      }

    @Volatile private var instance: HotspotUsageDatabase? = null

    fun getInstance(context: Context): HotspotUsageDatabase =
      instance
        ?: synchronized(this) {
          instance
            ?: Room.databaseBuilder(
                context.applicationContext,
                HotspotUsageDatabase::class.java,
                "hotspot_usage_reports.db",
              )
              .addMigrations(MIGRATION_1_2)
              .build()
              .also { instance = it }
        }

    fun createInMemoryForTest(context: Context): HotspotUsageDatabase =
      Room.inMemoryDatabaseBuilder(context.applicationContext, HotspotUsageDatabase::class.java)
        .addMigrations(MIGRATION_1_2)
        .build()
  }
}
