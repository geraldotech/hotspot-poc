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
)

data class DailySummaryBucket(
  @ColumnInfo(name = "date_yyyy_mm_dd") val dateYyyyMmDd: String,
  @ColumnInfo(name = "total_bytes") val totalBytes: Long,
  @ColumnInfo(name = "cellular_bytes") val cellularBytes: Long,
  @ColumnInfo(name = "wifi_sharing_bytes") val wifiSharingBytes: Long,
)

data class ClientRangeTotalBucket(
  @ColumnInfo(name = "mac") val mac: String,
  @ColumnInfo(name = "total_bytes") val totalBytes: Long,
  @ColumnInfo(name = "cellular_bytes") val cellularBytes: Long,
  @ColumnInfo(name = "wifi_sharing_bytes") val wifiSharingBytes: Long,
)

@Dao
interface UsageReportDao {
  @Query("SELECT * FROM usage_accounting_checkpoints WHERE mac = :mac LIMIT 1")
  fun getCheckpoint(mac: String): UsageAccountingCheckpointEntity?

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  fun upsertCheckpoint(checkpoint: UsageAccountingCheckpointEntity)

  @Query("SELECT * FROM daily_client_usage WHERE date_yyyy_mm_dd = :date AND mac = :mac LIMIT 1")
  fun getDailyUsageRow(date: String, mac: String): DailyClientUsageEntity?

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  fun upsertDailyUsage(row: DailyClientUsageEntity)

  @Transaction
  fun addDailyUsageDelta(
    date: String,
    mac: String,
    deltaTotalBytes: Long,
    deltaCellularBytes: Long,
    deltaWifiSharingBytes: Long,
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
          updatedAtMs = nowMs,
        )
      } else {
        existing.copy(
          totalBytes = existing.totalBytes + deltaTotalBytes.coerceAtLeast(0L),
          cellularBytes = existing.cellularBytes + deltaCellularBytes.coerceAtLeast(0L),
          wifiSharingBytes = existing.wifiSharingBytes + deltaWifiSharingBytes.coerceAtLeast(0L),
          updatedAtMs = nowMs,
        )
      }
    upsertDailyUsage(next)
  }

  @Insert
  fun insertEvent(event: ClientUsageEventEntity)

  @Query(
    "SELECT * FROM daily_client_usage " +
      "WHERE mac = :mac AND date_yyyy_mm_dd >= :fromDate AND date_yyyy_mm_dd <= :toDate " +
      "ORDER BY date_yyyy_mm_dd ASC"
  )
  fun queryClientDailyRange(mac: String, fromDate: String, toDate: String): List<DailyClientUsageEntity>

  @Query(
    "SELECT * FROM client_usage_events " +
      "WHERE mac = :mac AND timestamp_ms >= :fromMs AND timestamp_ms <= :toMs " +
      "ORDER BY timestamp_ms DESC LIMIT 200"
  )
  fun queryClientEventsRange(mac: String, fromMs: Long, toMs: Long): List<ClientUsageEventEntity>

  @Query(
    "SELECT date_yyyy_mm_dd, SUM(total_bytes) AS total_bytes, " +
      "SUM(cellular_bytes) AS cellular_bytes, SUM(wifi_sharing_bytes) AS wifi_sharing_bytes " +
      "FROM daily_client_usage " +
      "WHERE date_yyyy_mm_dd >= :fromDate AND date_yyyy_mm_dd <= :toDate " +
      "GROUP BY date_yyyy_mm_dd ORDER BY date_yyyy_mm_dd ASC"
  )
  fun querySummaryDailyTotals(fromDate: String, toDate: String): List<DailySummaryBucket>

  @Query(
    "SELECT mac, SUM(total_bytes) AS total_bytes, " +
      "SUM(cellular_bytes) AS cellular_bytes, SUM(wifi_sharing_bytes) AS wifi_sharing_bytes " +
      "FROM daily_client_usage " +
      "WHERE date_yyyy_mm_dd >= :fromDate AND date_yyyy_mm_dd <= :toDate " +
      "GROUP BY mac ORDER BY total_bytes DESC"
  )
  fun querySummaryByClient(fromDate: String, toDate: String): List<ClientRangeTotalBucket>

  @Query("DELETE FROM daily_client_usage")
  fun clearDailyUsage()

  @Query("DELETE FROM client_usage_events")
  fun clearEvents()

  @Query("DELETE FROM usage_accounting_checkpoints")
  fun clearCheckpoints()
}

@Database(
  entities = [
    DailyClientUsageEntity::class,
    ClientUsageEventEntity::class,
    UsageAccountingCheckpointEntity::class,
  ],
  version = 1,
  exportSchema = false,
)
abstract class HotspotUsageDatabase : RoomDatabase() {
  abstract fun usageReportDao(): UsageReportDao

  companion object {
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
              .allowMainThreadQueries()
              .build()
              .also { instance = it }
        }

    fun createInMemoryForTest(context: Context): HotspotUsageDatabase =
      Room.inMemoryDatabaseBuilder(context.applicationContext, HotspotUsageDatabase::class.java)
        .allowMainThreadQueries()
        .build()
  }
}
