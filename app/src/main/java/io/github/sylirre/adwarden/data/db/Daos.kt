// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sylirre

package io.github.sylirre.adwarden.data.db

import androidx.room.Dao
import androidx.room.Delete
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import androidx.room.Upsert
import kotlinx.coroutines.flow.Flow

@Dao
interface FilterDao {

    @Query("SELECT * FROM filter_subscription ORDER BY name")
    fun subscriptions(): Flow<List<FilterSubscription>>

    @Query("SELECT * FROM filter_subscription")
    suspend fun subscriptionsOnce(): List<FilterSubscription>

    @Query("SELECT COUNT(*) FROM filter_subscription")
    suspend fun subscriptionCount(): Int

    @Upsert
    suspend fun upsertSubscription(subscription: FilterSubscription)

    @Upsert
    suspend fun upsertSubscriptions(subscriptions: List<FilterSubscription>)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertSubscriptionsIgnore(subscriptions: List<FilterSubscription>)

    @Query("DELETE FROM filter_subscription WHERE id = :id")
    suspend fun deleteSubscription(id: String)

    @Query("UPDATE filter_subscription SET enabled = :enabled WHERE id = :id")
    suspend fun setEnabled(id: String, enabled: Boolean)

    // Conditional on the old URL so it never clobbers anything but the exact
    // superseded default; the stale validators are cleared with it.
    @Query(
        "UPDATE filter_subscription SET url = :newUrl, etag = NULL, lastModified = NULL " +
            "WHERE id = :id AND url = :oldUrl",
    )
    suspend fun migrateUrl(id: String, oldUrl: String, newUrl: String)

    @Query(
        "UPDATE filter_subscription SET etag = :etag, lastModified = :lastModified, " +
            "lastSyncMs = :syncedAt, ruleCount = :ruleCount WHERE id = :id",
    )
    suspend fun updateSyncMeta(
        id: String,
        etag: String?,
        lastModified: String?,
        syncedAt: Long,
        ruleCount: Int,
    )

    @Query("SELECT * FROM custom_rule ORDER BY createdMs DESC")
    fun customRules(): Flow<List<CustomRule>>

    @Query("SELECT * FROM custom_rule WHERE enabled = 1")
    suspend fun enabledCustomRules(): List<CustomRule>

    @Insert
    suspend fun insertCustomRule(rule: CustomRule): Long

    @Delete
    suspend fun deleteCustomRule(rule: CustomRule)

    // --- scriptlet resource pack (P4-3) ---

    @Query("SELECT * FROM scriptlet_pack LIMIT 1")
    fun scriptletPack(): Flow<ScriptletPack?>

    @Query("SELECT * FROM scriptlet_pack LIMIT 1")
    suspend fun scriptletPackOnce(): ScriptletPack?

    @Query("SELECT COUNT(*) FROM scriptlet_pack")
    suspend fun scriptletPackCount(): Int

    @Upsert
    suspend fun upsertScriptletPack(pack: ScriptletPack)

    @Query("UPDATE scriptlet_pack SET enabled = :enabled WHERE id = :id")
    suspend fun setScriptletPackEnabled(id: String, enabled: Boolean)

    @Query(
        "UPDATE scriptlet_pack SET etag = :etag, lastModified = :lastModified, " +
            "lastSyncMs = :syncedAt WHERE id = :id",
    )
    suspend fun updateScriptletPackSyncMeta(id: String, etag: String?, lastModified: String?, syncedAt: Long)
}

@Dao
interface AppRuleDao {

    @Query("SELECT * FROM app_rule")
    fun rules(): Flow<List<AppRule>>

    @Query("SELECT * FROM app_rule")
    suspend fun rulesOnce(): List<AppRule>

    @Upsert
    suspend fun upsert(rule: AppRule)

    @Query("DELETE FROM app_rule WHERE packageName = :packageName")
    suspend fun deleteByPackage(packageName: String)
}

/** A ranked ("top blocked") result: a domain/uid [key] and its summed [count]. */
data class TallyRank(val key: String, val count: Long)

@Dao
interface StatsDao {

    // Android 9 (API 28) ships SQLite 3.22, before 3.24's UPSERT syntax (`ON CONFLICT DO UPDATE`).
    // Using `INSERT OR IGNORE` + `UPDATE` inside `@Transaction` gives atomic read-modify-write
    // semantics across all SQLite versions.
    @Query(
        "INSERT OR IGNORE INTO daily_stat (dateEpochDay, packets, bytes, tcpPackets, dnsQueries, blocked) " +
            "VALUES (:day, 0, 0, 0, 0, 0)",
    )
    suspend fun insertEmptyDaily(day: Long)

    @Query(
        "UPDATE daily_stat SET " +
            "packets = packets + :packets, bytes = bytes + :bytes, " +
            "tcpPackets = tcpPackets + :tcpPackets, dnsQueries = dnsQueries + :dnsQueries, " +
            "blocked = blocked + :blocked " +
            "WHERE dateEpochDay = :day",
    )
    suspend fun incrementDaily(
        day: Long,
        packets: Long,
        bytes: Long,
        tcpPackets: Long,
        dnsQueries: Long,
        blocked: Long,
    )

    @Transaction
    suspend fun addDaily(
        day: Long,
        packets: Long,
        bytes: Long,
        tcpPackets: Long,
        dnsQueries: Long,
        blocked: Long,
    ) {
        insertEmptyDaily(day)
        incrementDaily(day, packets, bytes, tcpPackets, dnsQueries, blocked)
    }

    // `key` and `count` are SQLite reserved words → backticked throughout.
    @Query(
        "INSERT OR IGNORE INTO blocked_tally (dateEpochDay, kind, `key`, `count`) " +
            "VALUES (:day, :kind, :key, 0)",
    )
    suspend fun insertEmptyTally(day: Long, kind: TallyKind, key: String)

    @Query(
        "UPDATE blocked_tally SET `count` = `count` + :count " +
            "WHERE dateEpochDay = :day AND kind = :kind AND `key` = :key",
    )
    suspend fun incrementTally(day: Long, kind: TallyKind, key: String, count: Long)

    @Transaction
    suspend fun addTally(day: Long, kind: TallyKind, key: String, count: Long) {
        insertEmptyTally(day, kind, key)
        incrementTally(day, kind, key, count)
    }

    /** Daily rows from [sinceDay] (inclusive) onward, oldest first — the bar chart source. */
    @Query("SELECT * FROM daily_stat WHERE dateEpochDay >= :sinceDay ORDER BY dateEpochDay")
    fun dailyStatsSince(sinceDay: Long): Flow<List<DailyStat>>

    /** Top [limit] keys of [kind] by summed count over the window from [sinceDay]. */
    @Query(
        "SELECT `key` AS `key`, SUM(`count`) AS `count` FROM blocked_tally " +
            "WHERE kind = :kind AND dateEpochDay >= :sinceDay " +
            "GROUP BY `key` ORDER BY `count` DESC LIMIT :limit",
    )
    fun topTallies(kind: TallyKind, sinceDay: Long, limit: Int): Flow<List<TallyRank>>
}
