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
package ghidra.app.util.exporter;

import java.io.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFileAttributeView;
import java.util.List;
import java.util.UUID;

import ghidra.app.util.DomainObjectService;
import ghidra.app.util.Option;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.HelpLocation;
import ghidra.util.task.TaskMonitor;
import utilities.util.FileUtilities;

/**
 * An {@link Exporter} that can export memory blocks as raw bytes
 */
public class BinaryExporter extends ProgramExporter {

	public BinaryExporter() {
		super("Raw Bytes", "bin", new HelpLocation("ExporterPlugin", "binary"));
	}

	@Override
	public boolean export(File file, DomainObject domainObj, AddressSetView addrSet,
			TaskMonitor monitor) throws IOException, ExporterException {

		Program program;
		try {
			program = getProgram(domainObj);
		}
		catch (ClassCastException e) {
			log.appendMsg("Unsupported type: " + domainObj.getClass().getName());
			return false;
		}

		Memory memory = program.getMemory();
		AddressSetView initializedAddressSet = memory.getAllInitializedAddressSet();

		if (addrSet == null) {
			addrSet = initializedAddressSet;
		}
		else {
			addrSet = addrSet.intersect(initializedAddressSet);
		}

		Path destination = file.getCanonicalFile().toPath();
		if (Files.exists(destination) && !Files.isRegularFile(destination)) {
			try (OutputStream out = Files.newOutputStream(destination)) {
				return writeRanges(memory, addrSet, out, monitor);
			}
		}
		if (Files.exists(destination) && !Files.isWritable(destination)) {
			throw new AccessDeniedException(destination.toString());
		}

		// createTempFile uses owner-only perms; createFile respects umask.
		Path temp;
		for (;;) {
			try {
				temp = Files.createFile(destination.getParent()
						.resolve(".ghidra-export-" + UUID.randomUUID() + ".tmp"));
				break;
			}
			catch (FileAlreadyExistsException e) {
				// UUID collision is vanishingly rare; retry with a new name.
			}
		}
		try {
			try (OutputStream out = Files.newOutputStream(temp)) {
				if (!writeRanges(memory, addrSet, out, monitor)) {
					return false;
				}
			}
			if (Files.exists(destination) &&
				Files.getFileAttributeView(destination, PosixFileAttributeView.class) != null) {
				Files.setPosixFilePermissions(temp, Files.getPosixFilePermissions(destination));
			}
			try {
				Files.move(temp, destination, StandardCopyOption.ATOMIC_MOVE,
					StandardCopyOption.REPLACE_EXISTING);
			}
			catch (AtomicMoveNotSupportedException e) {
				Files.move(temp, destination, StandardCopyOption.REPLACE_EXISTING);
			}
			return true;
		}
		finally {
			Files.deleteIfExists(temp);
		}
	}

	private boolean writeRanges(Memory memory, AddressSetView addresses, OutputStream out,
			TaskMonitor monitor) throws IOException, ExporterException {
		byte[] buffer = new byte[FileUtilities.IO_BUFFER_SIZE];
		try {
			for (AddressRange range : addresses.getAddressRanges()) {
				Address start = range.getMinAddress();
				long length = range.getLength();
				for (long offset = 0; offset < length;) {
					if (monitor != null && monitor.isCancelled()) {
						return false;
					}
					int size = (int) Math.min(buffer.length, length - offset);
					Address address = start.add(offset);
					int count = memory.getBytes(address, buffer, 0, size);
					if (count <= 0) {
						throw new ExporterException("No bytes read at " + address);
					}
					out.write(buffer, 0, count);
					offset += count;
				}
			}
		}
		catch (MemoryAccessException e) {
			throw new ExporterException(e);
		}
		return monitor == null || !monitor.isCancelled();
	}

	@Override
	public List<Option> getOptions(DomainObjectService domainObjectService) {
		return EMPTY_OPTIONS;
	}

	@Override
	public void setOptions(List<Option> options) {
		// No options
	}
}
