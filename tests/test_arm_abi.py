import struct
import unittest

from il2cpp_dumper_py.io.binary_stream import BinaryStream
from il2cpp_dumper_py.il2cpp.structures import (
    Il2CppCodeRegistration,
    Il2CppMetadataRegistration,
    Il2CppGenericMethodFunctionsDefinitions,
)


class NativeAbiTests(unittest.TestCase):
    def _exercise(self, is_32bit):
        stream = BinaryStream(b"")
        stream.is_32bit = is_32bit
        stream.version = 31.0

        slot = "I" if is_32bit else "Q"
        values = list(range(1, 18))
        payload = struct.pack("<" + slot * len(values), *values)
        stream = BinaryStream(payload)
        stream.is_32bit = is_32bit
        stream.version = 31.0
        parsed = stream.read_class(Il2CppCodeRegistration)
        self.assertEqual(parsed.reverse_pinvoke_wrapper_count, 1)
        self.assertEqual(parsed.reverse_pinvoke_wrappers, 2)
        self.assertEqual(parsed.generic_method_pointers_count, 3)
        self.assertEqual(parsed.generic_method_pointers, 4)
        self.assertEqual(parsed.generic_adjustor_thunks, 5)
        self.assertEqual(parsed.invoker_pointers_count, 6)
        self.assertEqual(parsed.invoker_pointers, 7)
        self.assertEqual(parsed.unresolved_virtual_call_count, 8)
        self.assertEqual(parsed.unresolved_virtual_call_pointers, 9)
        self.assertEqual(parsed.unresolved_instance_call_pointers, 10)
        self.assertEqual(parsed.unresolved_static_call_pointers, 11)
        self.assertEqual(parsed.interop_data_count, 12)
        self.assertEqual(parsed.interop_data, 13)
        self.assertEqual(parsed.windows_runtime_factory_count, 14)
        self.assertEqual(parsed.windows_runtime_factory_table, 15)
        self.assertEqual(parsed.code_gen_modules_count, 16)
        self.assertEqual(parsed.code_gen_modules, 17)

        metadata_values = list(range(101, 117))
        metadata_payload = struct.pack("<" + slot * len(metadata_values), *metadata_values)
        metadata_stream = BinaryStream(metadata_payload)
        metadata_stream.is_32bit = is_32bit
        metadata_stream.version = 31.0
        metadata = metadata_stream.read_class(Il2CppMetadataRegistration)
        self.assertEqual(metadata.generic_classes_count, 101)
        self.assertEqual(metadata.generic_classes, 102)
        self.assertEqual(metadata.types_count, 107)
        self.assertEqual(metadata.types, 108)
        self.assertEqual(metadata.field_offsets_count, 111)
        self.assertEqual(metadata.type_definitions_sizes_count, 113)
        self.assertEqual(metadata.metadata_usages, 116)

        expected_slot = 4 if is_32bit else 8
        self.assertEqual(stream.size_of(Il2CppCodeRegistration), 17 * expected_slot)
        self.assertEqual(metadata_stream.size_of(Il2CppMetadataRegistration), 16 * expected_slot)

    def test_arm32_layout(self):
        self._exercise(True)

    def test_arm64_layout(self):
        self._exercise(False)

    def test_generic_method_index_is_unsigned_uint32(self):
        stream = BinaryStream(struct.pack('<IIII', 0xF0000001, 3, 4, 5))
        stream.is_32bit = True
        stream.version = 31.0
        parsed = stream.read_class_fast(Il2CppGenericMethodFunctionsDefinitions)
        self.assertEqual(parsed.generic_method_index, 0xF0000001)
        self.assertEqual(parsed.indices.method_index, 3)
        self.assertEqual(parsed.indices.invoker_index, 4)
        self.assertEqual(parsed.indices.adjustor_thunk, 5)
        self.assertEqual(stream.position, 16)


if __name__ == "__main__":
    unittest.main()
