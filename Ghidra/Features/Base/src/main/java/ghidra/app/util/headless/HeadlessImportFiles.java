/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.headless;

import java.io.IOException;
import java.util.*;

import ghidra.app.util.opinion.Loaded;
import ghidra.framework.model.*;
import ghidra.util.InvalidNameException;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Stages all files produced by one loader before replacing any existing project files. */
class HeadlessImportFiles implements AutoCloseable {
	private final boolean overwrite;
	private final boolean commit;
	private final SequencedMap<String, Entry> entries = new LinkedHashMap<>();
	private final List<DomainFile> alreadySaved = new ArrayList<>();
	private boolean published;

	private static class Entry {
		final DomainFolder folder;
		final String name;
		final String originalId;
		final String stagedId;
		DomainFile staged;
		DomainFile backup;

		Entry(DomainFolder folder, String name, String originalId, DomainFile staged) {
			this.folder = folder;
			this.name = name;
			this.originalId = originalId;
			this.staged = staged;
			this.stagedId = staged.getFileID();
		}
	}

	HeadlessImportFiles(boolean overwrite, boolean commit) {
		this.overwrite = overwrite;
		this.commit = commit;
	}

	void save(Loaded<?> loaded) throws IOException {
		int stagedCount = entries.size();
		try {
			DomainFile saved = loaded.save(TaskMonitor.DUMMY, this::stage);
			if (entries.size() == stagedCount) {
				// LoadedOpen and loader-specific saves can return an existing file.
				alreadySaved.add(saved);
			}
		}
		catch (IOException | InvalidNameException | CancelledException e) {
			throw new IOException("Save failed for " + loaded, e);
		}
	}

	DomainFile stage(DomainFolder folder, String name, DomainObject object, TaskMonitor monitor)
			throws IOException, InvalidNameException, CancelledException {
		String path = folder.getPathname() + DomainFolder.SEPARATOR + name;
		if (entries.containsKey(path)) {
			throw new IOException("Multiple import results target " + path);
		}
		DomainFile existing = folder.getFile(name);
		checkOverwrite(existing);
		DomainFile file = folder.createFile("import-" + UUID.randomUUID(), object, monitor);
		entries.put(path, new Entry(folder, name, existing == null ? null : existing.getFileID(), file));
		return file;
	}

	private void checkOverwrite(DomainFile existing) throws IOException {
		if (existing == null) {
			return;
		}
		if (!overwrite) {
			throw new IOException("Destination already exists: " + existing.getPathname());
		}
		if (existing.isVersioned() && !commit) {
			throw new IOException("Overwriting a versioned file requires -commit: " + existing);
		}
		if (existing.isHijacked() || existing.isOpen() || existing.isBusy() ||
			existing.getFileID() == null) {
			throw new IOException("Cannot safely replace project file " + existing.getPathname());
		}
	}

	// The caller closes all loaded objects before renaming their files.
	List<DomainFile> publish() throws IOException, InvalidNameException {
		for (Entry entry : entries.values()) {
			checkDestination(entry);
		}
		List<DomainFile> files = new ArrayList<>();
		for (Entry entry : entries.values()) {
			DomainFile existing = checkDestination(entry);
			if (existing != null) {
				if (existing.isCheckedOut()) {
					existing.undoCheckout(true); // retain local edits in the project's keep file
				}
				String backupName = "import-backup-" + UUID.randomUUID();
				Msg.info(this, "Backing up " + existing.getPathname() + " as " + backupName);
				entry.backup = existing.setName(backupName);
			}
			entry.staged = entry.staged.setName(entry.name);
			files.add(entry.staged);
		}
		published = true;
		files.addAll(alreadySaved);
		return files;
	}

	private DomainFile checkDestination(Entry entry) throws IOException {
		DomainFile existing = entry.folder.getFile(entry.name);
		checkOverwrite(existing);
		if (!Objects.equals(entry.originalId, existing == null ? null : existing.getFileID())) {
			throw new IOException("Import destination changed: " + entry.folder + "/" + entry.name);
		}
		return existing;
	}

	// Delete backups only after all requested repository commits have also succeeded.
	void finish() throws IOException {
		for (Entry entry : entries.values()) {
			if (entry.backup != null) {
				entry.backup.delete();
				entry.backup = null;
			}
		}
	}

	@Override
	public void close() throws IOException {
		IOException failure = null;
		for (Entry entry : entries.reversed().values()) {
			if (published) {
				if (entry.backup != null) {
					Msg.warn(this, "Previous contents of " + entry.name + " retained at " +
						entry.backup.getPathname());
				}
				continue;
			}
			try {
				if (entry.staged.exists()) {
					if (entry.stagedId == null || !entry.stagedId.equals(entry.staged.getFileID())) {
						throw new IOException("Staged file identity changed");
					}
					entry.staged.delete();
				}
				if (entry.backup != null) {
					entry.backup.setName(entry.name);
				}
			}
			catch (IOException | InvalidNameException e) {
				String location = entry.backup != null ? entry.backup.getPathname()
						: entry.staged.getPathname();
				if (failure == null) {
					failure = new IOException("Could not fully roll back import");
				}
				failure.addSuppressed(new IOException("Inspect " + location, e));
			}
		}
		if (failure != null) {
			throw failure;
		}
	}
}
