// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sylirre

package io.github.sylirre.adwarden.ui.screens

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.github.sylirre.adwarden.data.FilterRepository
import io.github.sylirre.adwarden.data.db.CustomRule
import io.github.sylirre.adwarden.data.db.FilterSubscription
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class FiltersViewModel @Inject constructor(
    private val repository: FilterRepository,
) : ViewModel() {

    val subscriptions: StateFlow<List<FilterSubscription>> = repository.subscriptions
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val customRules: StateFlow<List<CustomRule>> = repository.customRules
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val totalRules: StateFlow<Long> = repository.subscriptions
        .map { subs -> subs.filter { it.enabled }.sumOf { it.ruleCount.toLong() } }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0L)

    init {
        viewModelScope.launch {
            repository.ensureSeeded()
            // Download lists + compile the engine if cache or any enabled list is missing.
            repository.scheduleSync(expedited = repository.needsSync())
        }
    }

    fun setEnabled(id: String, enabled: Boolean) {
        viewModelScope.launch { repository.setSubscriptionEnabled(id, enabled) }
    }

    fun addSubscription(url: String, name: String = "", onResult: (Boolean) -> Unit = {}) {
        viewModelScope.launch {
            val ok = repository.addCustomSubscription(url, name)
            onResult(ok)
        }
    }

    fun deleteSubscription(id: String) {
        viewModelScope.launch { repository.deleteCustomSubscription(id) }
    }

    fun addRule(rule: String) {
        viewModelScope.launch { repository.addCustomRule(rule) }
    }

    fun deleteRule(rule: CustomRule) {
        viewModelScope.launch { repository.deleteCustomRule(rule) }
    }
}
