package com.sshvpn.direct.ui

import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.sshvpn.direct.databinding.ActivityAppPickerBinding
import com.sshvpn.direct.databinding.ItemAppRowBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class AppPickerActivity : AppCompatActivity() {

    private lateinit var binding: ActivityAppPickerBinding
    private val selectedPackages = LinkedHashSet<String>()
    private var allApps: List<AppEntry> = emptyList()
    private lateinit var adapter: AppListAdapter

    data class AppEntry(
        val label: String,
        val packageName: String,
        val icon: Drawable,
        val isSystem: Boolean
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityAppPickerBinding.inflate(layoutInflater)
        setContentView(binding.root)

        val modeTitle = intent.getStringExtra(EXTRA_TITLE) ?: "选择应用"
        binding.pickerToolbar.title = modeTitle

        intent.getStringArrayListExtra(EXTRA_SELECTED_PACKAGES)?.let {
            selectedPackages.addAll(it)
        }

        adapter = AppListAdapter(selectedPackages) { updateConfirmText() }
        binding.rvApps.layoutManager = LinearLayoutManager(this)
        binding.rvApps.adapter = adapter

        binding.etSearchApp.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) = applyFilter()
        })

        binding.switchShowSystem.setOnCheckedChangeListener { _, _ -> applyFilter() }

        binding.btnClearAll.setOnClickListener {
            selectedPackages.clear()
            adapter.notifyDataSetChanged()
            updateConfirmText()
        }

        binding.btnConfirmApps.setOnClickListener {
            val out = Intent().putStringArrayListExtra(
                EXTRA_SELECTED_PACKAGES,
                ArrayList(selectedPackages)
            )
            setResult(Activity.RESULT_OK, out)
            finish()
        }

        updateConfirmText()
        loadInstalledApps()
    }

    private fun loadInstalledApps() {
        lifecycleScope.launch {
            val loaded = withContext(Dispatchers.IO) {
                val pm = packageManager
                val selfPkg = packageName
                pm.getInstalledApplications(PackageManager.GET_META_DATA)
                    .asSequence()
                    .filter { it.packageName != selfPkg }
                    .map { app ->
                        val isSys = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                            (app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                        AppEntry(
                            label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(app.packageName),
                            packageName = app.packageName,
                            icon = runCatching { pm.getApplicationIcon(app) }.getOrElse { pm.defaultActivityIcon },
                            isSystem = isSys
                        )
                    }
                    .sortedWith(
                        compareByDescending<AppEntry> { selectedPackages.contains(it.packageName) }
                            .thenBy { it.label.lowercase() }
                    )
                    .toList()
            }
            allApps = loaded
            applyFilter()
        }
    }

    private fun applyFilter() {
        val query = binding.etSearchApp.text?.toString()?.trim()?.lowercase().orEmpty()
        val showSystem = binding.switchShowSystem.isChecked
        val filtered = allApps.filter { app ->
            val sysOk = showSystem || !app.isSystem || selectedPackages.contains(app.packageName)
            val queryOk = query.isEmpty() ||
                app.label.lowercase().contains(query) ||
                app.packageName.lowercase().contains(query)
            sysOk && queryOk
        }
        adapter.submit(filtered)
    }

    private fun updateConfirmText() {
        binding.btnConfirmApps.text = "确定 (已选 ${selectedPackages.size} 个应用)"
    }

    private class AppListAdapter(
        private val selected: MutableSet<String>,
        private val onSelectionChanged: () -> Unit
    ) : RecyclerView.Adapter<AppListAdapter.VH>() {

        private var items: List<AppEntry> = emptyList()

        fun submit(newItems: List<AppEntry>) {
            items = newItems
            notifyDataSetChanged()
        }

        class VH(val b: ItemAppRowBinding) : RecyclerView.ViewHolder(b.root)

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemAppRowBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            holder.b.ivAppIcon.setImageDrawable(item.icon)
            holder.b.tvAppName.text = item.label
            holder.b.tvPkgName.text = item.packageName
            holder.b.cbAppSelected.isChecked = selected.contains(item.packageName)
            holder.b.root.setOnClickListener {
                if (selected.contains(item.packageName)) {
                    selected.remove(item.packageName)
                } else {
                    selected.add(item.packageName)
                }
                holder.b.cbAppSelected.isChecked = selected.contains(item.packageName)
                onSelectionChanged()
            }
        }
    }

    companion object {
        const val EXTRA_SELECTED_PACKAGES = "extra_selected_packages"
        const val EXTRA_TITLE = "extra_title"
    }
}
