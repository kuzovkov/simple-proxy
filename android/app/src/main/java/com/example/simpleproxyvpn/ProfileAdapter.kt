package com.example.simpleproxyvpn

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.appcompat.widget.AppCompatImageButton
import androidx.recyclerview.widget.RecyclerView

/**
 * Profile list adapter. Row tap and the pencil both open the profile
 * form; play/stop only appears for complete profiles and stops the
 * running one / starts this one. The running profile gets a green
 * background and left accent bar.
 */
class ProfileAdapter(
    private var profiles: MutableList<Profile>,
    private var activeProfileId: String?,
    private val onOpen: (Profile) -> Unit,
    private val onPlayStop: (Profile) -> Unit,
    private val onDelete: (Profile) -> Unit
) : RecyclerView.Adapter<ProfileAdapter.ViewHolder>() {

    fun setProfiles(newProfiles: MutableList<Profile>, newActiveId: String?) {
        profiles = newProfiles
        activeProfileId = newActiveId
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_profile, parent, false)
        return ViewHolder(view)
    }

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        val profile = profiles[position]
        val isActive = profile.id == activeProfileId

        holder.root.setBackgroundResource(
            if (isActive) R.drawable.bg_profile_active else R.drawable.bg_profile
        )
        holder.activeIndicator.visibility = if (isActive) View.VISIBLE else View.GONE
        holder.nameText.text = profile.displayName()
        holder.subtitleText.text = "${profile.serverIp} : ${profile.serverPort}"

        // Play/stop only for complete profiles; stop icon when active.
        holder.playStopButton.visibility =
            if (profile.isComplete()) View.VISIBLE else View.GONE
        holder.playStopButton.setImageResource(
            if (isActive) R.drawable.ic_stop else R.drawable.ic_play_arrow
        )
        holder.playStopButton.contentDescription =
            if (isActive) holder.itemView.context.getString(R.string.stop_profile)
            else holder.itemView.context.getString(R.string.start_profile)

        // A running profile cannot be deleted.
        holder.deleteButton.isEnabled = !isActive
        holder.deleteButton.alpha = if (isActive) 0.35f else 1.0f

        holder.root.setOnClickListener { onOpen(profile) }
        holder.editButton.setOnClickListener { onOpen(profile) }
        holder.playStopButton.setOnClickListener { onPlayStop(profile) }
        holder.deleteButton.setOnClickListener { if (!isActive) onDelete(profile) }
    }

    override fun getItemCount(): Int = profiles.size

    class ViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        val root: View = itemView
        val activeIndicator: View = itemView.findViewById(R.id.activeIndicator)
        val nameText: TextView = itemView.findViewById(R.id.profileNameTextView)
        val subtitleText: TextView = itemView.findViewById(R.id.profileSubtitleTextView)
        val playStopButton: AppCompatImageButton =
            itemView.findViewById(R.id.playStopButton)
        val editButton: AppCompatImageButton = itemView.findViewById(R.id.editButton)
        val deleteButton: AppCompatImageButton =
            itemView.findViewById(R.id.deleteButton)
    }
}
