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
package ghidra.app.plugin.core.clear;

import static org.junit.Assert.*;

import org.junit.Test;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.CodeBlock;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.util.task.TaskMonitor;

public class FlowRepairBlockModelTest extends AbstractGhidraHeadlessIntegrationTest {

	@Test
	public void testLookupAfterClearingInstruction() throws Exception {
		ProgramBuilder builder = new ProgramBuilder("flow", ProgramBuilder._X86);
		try {
			builder.createMemory("text", "1000", 3);
			builder.setBytes("1000", "90 90 c3", true);
			var model = new ClearFlowAndRepairCmd.FlowRepairBlockModel(builder.getProgram());
			Address start = builder.addr("1000");
			Address end = start.add(2);
			CodeBlock original = model.getFirstCodeBlockContaining(end, TaskMonitor.DUMMY);
			assertEquals(start, original.getMinAddress());
			assertSame(original, model.getFirstCodeBlockContaining(start, TaskMonitor.DUMMY));

			builder.clearCodeUnits("1001", "1001", false);
			assertNull(model.getFirstCodeBlockContaining(start.add(1), TaskMonitor.DUMMY));
			assertEquals(end, model.getFirstCodeBlockContaining(end, TaskMonitor.DUMMY)
					.getMinAddress());
		}
		finally {
			builder.dispose();
		}
	}
}
