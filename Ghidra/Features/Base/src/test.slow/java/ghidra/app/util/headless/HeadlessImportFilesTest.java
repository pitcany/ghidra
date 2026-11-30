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

import static org.junit.Assert.*;

import java.io.*;
import java.nio.file.Files;
import java.util.List;

import org.junit.*;
import org.junit.rules.TemporaryFolder;

import ghidra.framework.model.*;
import ghidra.program.database.ProgramBuilder;
import ghidra.project.test.TestProjectManager;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.util.task.TaskMonitor;

public class HeadlessImportFilesTest extends AbstractGhidraHeadlessIntegrationTest {
	@Rule public TemporaryFolder temp = new TemporaryFolder();
	private Project project;
	private DomainFolder root;

	@Before
	public void openProject() throws Exception {
		ProjectLocator locator = new ProjectLocator(temp.getRoot().getPath(), "Import");
		project = TestProjectManager.get().createProject(locator, null, true);
		root = project.getProjectData().getRootFolder();
	}

	@After
	public void closeProject() {
		if (project != null) {
			project.close();
		}
	}

	private DomainFile write(String name, HeadlessImportFiles files) throws Exception {
		ProgramBuilder builder = new ProgramBuilder(name, ProgramBuilder._TOY);
		try {
			return files == null ? root.createFile(name, builder.getProgram(), TaskMonitor.DUMMY)
					: files.stage(root, name, builder.getProgram(), TaskMonitor.DUMMY);
		}
		finally {
			builder.dispose();
		}
	}

	@Test
	public void testLaterDestinationConflictRestoresFirstOriginal() throws Exception {
		String first = write("first", null).getFileID();
		String second;
		try (HeadlessImportFiles files = new HeadlessImportFiles(true, false)) {
			write("first", files);
			write("second", files);
			assertEquals(first, root.getFile("first").getFileID());
			second = write("second", null).getFileID();
			assertThrows(IOException.class, files::publish);
		}
		assertEquals(first, root.getFile("first").getFileID());
		assertEquals(second, root.getFile("second").getFileID());
		assertEquals(2, root.getFiles().length);
	}

	@Test
	public void testSaveFailureLeavesOriginalInPlace() throws Exception {
		String original = write("first", null).getFileID();
		try (HeadlessImportFiles files = new HeadlessImportFiles(true, false)) {
			write("first", files);
			assertThrows(IOException.class, () -> write("first", files));
		}
		assertEquals(original, root.getFile("first").getFileID());
		assertEquals(1, root.getFiles().length);
	}

	@Test
	public void testFailedImportContinuesBatchAndReportsFailure() throws Exception {
		String original = write("first.bin", null).getFileID();
		ProjectLocator locator = project.getProjectLocator();
		project.close();
		project = null;
		File first = temp.newFile("first.bin");
		File second = temp.newFile("second.bin");
		Files.write(first.toPath(), new byte[] { 1, 2 });
		Files.write(second.toPath(), new byte[] { 3, 4 });

		HeadlessAnalyzer analyzer = HeadlessAnalyzer.getInstance();
		analyzer.reset();
		try {
			HeadlessOptions options = analyzer.getOptions();
			options.enableAnalysis(false);
			options.setLoader("BinaryLoader");
			options.setLanguageAndCompiler(ProgramBuilder._TOY, null);
			IOException failure = assertThrows(IOException.class, () -> analyzer.processLocal(
				temp.getRoot().getPath(), "Import", "/", List.of(first, second)));
			assertTrue(failure.getMessage(), failure.getMessage().contains("1 input"));
		}
		finally {
			analyzer.reset();
		}
		project = TestProjectManager.get().openProject(locator, false, false);
		root = project.getProjectData().getRootFolder();
		assertEquals(original, root.getFile("first.bin").getFileID());
		assertNotNull(root.getFile("second.bin"));
		assertEquals(2, root.getFiles().length);
	}

	@Test
	public void testRenameFailureRollsBackPromotedReplacement() throws Exception {
		String original = write("first", null).getFileID();
		try (HeadlessImportFiles files = new HeadlessImportFiles(true, false)) {
			write("first", files);
			DomainFile staged = write("second", files);
			DomainObject open = staged.getDomainObject(this, false, false, TaskMonitor.DUMMY);
			try {
				assertThrows(IOException.class, files::publish);
			}
			finally {
				open.release(this);
			}
		}
		assertEquals(original, root.getFile("first").getFileID());
		assertEquals(1, root.getFiles().length);
	}

	@Test
	public void testVersionedOverwriteKeepsCheckedOutContents() throws Exception {
		DomainFile first = write("first", null);
		first.addToVersionControl("initial", true, TaskMonitor.DUMMY);
		assertTrue(first.isCheckedOut());
		try (HeadlessImportFiles files = new HeadlessImportFiles(true, false)) {
			assertThrows(IOException.class, () -> write("first", files));
		}
		assertTrue(first.isCheckedOut());
		try (HeadlessImportFiles files = new HeadlessImportFiles(true, true)) {
			String id = write("first", files).getFileID();
			DomainFile replacement = files.publish().getFirst();
			replacement.addToVersionControl("replacement", false, TaskMonitor.DUMMY);
			files.finish();
			assertEquals(id, root.getFile("first").getFileID());
			assertNotNull(root.getFile("first.keep"));
			assertEquals(2, root.getFiles().length);
		}
	}

	@Test
	public void testSuccessfulReplacement() throws Exception {
		write("first", null);
		try (HeadlessImportFiles files = new HeadlessImportFiles(true, false)) {
			String replacement = write("first", files).getFileID();
			assertEquals(replacement, files.publish().getFirst().getFileID());
			files.finish();
			assertEquals(replacement, root.getFile("first").getFileID());
		}
		assertEquals(1, root.getFiles().length);
	}
}
