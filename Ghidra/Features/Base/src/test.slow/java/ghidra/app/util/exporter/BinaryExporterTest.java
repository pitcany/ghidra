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

import static org.junit.Assert.*;

import java.nio.file.*;
import java.util.*;

import org.junit.*;
import org.junit.rules.TemporaryFolder;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.StubProgram;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.util.task.*;
import utilities.util.FileUtilities;

public class BinaryExporterTest extends AbstractGhidraHeadlessIntegrationTest {
	@Rule public TemporaryFolder temp = new TemporaryFolder();
	private ProgramBuilder builder;
	private byte[] bytes;
	private Path output;

	@Before
	public void setUpProgram() throws Exception {
		builder = new ProgramBuilder("Raw", ProgramBuilder._TOY);
		bytes = new byte[2 * FileUtilities.IO_BUFFER_SIZE + 37];
		new Random(19).nextBytes(bytes);
		builder.createMemory("input", "1000", bytes.length);
		builder.setBytes("1000", bytes);
		output = temp.getRoot().toPath().resolve("out.bin");
	}

	@After
	public void closeProgram() {
		builder.dispose();
	}

	@Test
	public void testSelectedRangesAcrossChunks() throws Exception {
		var base = builder.addr("1000");
		AddressSet selection = new AddressSet(base, base.add(7));
		selection.add(base.add(23), base.add(bytes.length - 1));
		assertTrue(new BinaryExporter().export(output.toFile(), builder.getProgram(), selection,
			TaskMonitor.DUMMY));
		byte[] expected = Arrays.copyOf(bytes, bytes.length - 15);
		System.arraycopy(bytes, 23, expected, 8, bytes.length - 23);
		assertArrayEquals(expected, Files.readAllBytes(output));
	}

	@Test
	public void testLargeRangeUsesBoundedReads() throws Exception {
		Address start = builder.addr("1000");
		AddressSet range = new AddressSet(start, start.add(1L << 31));
		TaskMonitorAdapter monitor = new TaskMonitorAdapter(true);
		Memory memory = new StubMemory() {
			@Override
			public AddressSetView getAllInitializedAddressSet() {
				return range;
			}

			@Override
			public int getBytes(Address addr, byte[] dest, int off, int size) {
				assertEquals(FileUtilities.IO_BUFFER_SIZE, dest.length);
				assertEquals(start, addr);
				monitor.cancel();
				return size;
			}
		};
		StubProgram program = new StubProgram() {
			@Override
			public Memory getMemory() {
				return memory;
			}
		};
		assertFalse(new BinaryExporter().export(output.toFile(), program, null, monitor));
		assertTrue(monitor.isCancelled());
		assertFalse(Files.exists(output));
	}

	@Test
	public void testCancelDuringExportPreservesOutput() throws Exception {
		byte[] previous = { 1, 2, 3 };
		Files.write(output, previous);
		TaskMonitor monitor = new TaskMonitorAdapter() {
			int checks;
			@Override
			public boolean isCancelled() {
				return ++checks > 1;
			}
		};
		assertFalse(new BinaryExporter().export(output.toFile(), builder.getProgram(), null, monitor));
		assertArrayEquals(previous, Files.readAllBytes(output));
		assertEquals(1, temp.getRoot().list().length);
	}
}
