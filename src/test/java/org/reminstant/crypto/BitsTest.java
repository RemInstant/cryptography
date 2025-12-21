package org.reminstant.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

class BitsTest {
  private static final Logger log = LoggerFactory.getLogger(BitsTest.class);

  // region --- String view ---

  @Test
  void testToBinaryString() {
    byte[] data = new byte[]{ (byte) 0b11110000, (byte) 0b01010101, (byte) 0b00000000 };
    String expected = "11110000 01010101 00000000";

    String actual = Bits.toBinaryString(data, " ");

    assertThat(actual).isEqualTo(expected);
  }

  @Test
  void testToHexString() {
    byte[] data = new byte[]{ (byte) 0b11110000, (byte) 0b01010101, (byte) 0b00000000 };
    String expected = "F0 55 00";

    String actual = Bits.toHexString(data, " ");

    assertThat(actual).isEqualTo(expected);
  }

  // TODO: from hex

  // endregion --- String view ---


  // region --- Logical operations ---

  // TODO: shifts

  static Stream<Arguments> shiftLeftProvider() {
    return Stream.of(
        Arguments.of((byte) 0b00001111,   5, (byte) 0b11100000),
        Arguments.of((byte) 0b00001111,  -2, (byte) 0b00000011),
        Arguments.of((byte) 0b00001111,  21, (byte) 0b00000000),
        Arguments.of((byte) 0b00001111, -21, (byte) 0b00000000)
    );
  }

  @ParameterizedTest
  @MethodSource("shiftLeftProvider")
  void testShiftLeft(byte data, int shift, byte expected) {
    byte actual = Bits.shiftLeft(data, shift);
    assertThat(actual).isEqualTo(expected);
  }


  static Stream<Arguments> shiftRightProvider() {
    return Stream.of(
        Arguments.of((byte) 0b00111100,   3, (byte) 0b00000111),
        Arguments.of((byte) 0b10111100,   3, (byte) 0b00010111),
        Arguments.of((byte) 0b00111100,  -3, (byte) 0b11100000),
        Arguments.of((byte) 0b00001111,  21, (byte) 0b00000000),
        Arguments.of((byte) 0b00001111, -21, (byte) 0b00000000)
    );
  }

  @ParameterizedTest
  @MethodSource("shiftRightProvider")
  void testShiftRight(byte data, int shift, byte expected) {
    byte actual = Bits.shiftRightUnsigned(data, shift);
    assertThat(actual).isEqualTo(expected);
  }

  // TODO: xor

  // endregion --- Logical operations ---

  // region --- Slicing & permuting & merging ---

  // TODO: permute

  // TODO: merge

  static Stream<Arguments> extractIntoProvider() {
    return Stream.of(
        Arguments.of( // 1
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 0,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 0, 24,
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }
        ),
        Arguments.of( // 2
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 0,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 0, 8,
            new byte[] { (byte) 0xAB, (byte) 0x00, (byte) 0x00 }
        ),
        Arguments.of( // 3
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 0,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 0, 9,
            new byte[] { (byte) 0xAB, (byte) 0x80, (byte) 0x00 }
        ),
        Arguments.of( // 4
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 8,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 0, 8,
            new byte[] { (byte) 0xCD, (byte) 0x00, (byte) 0x00 }
        ),
        Arguments.of( // 5
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 8,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 0, 9,
            new byte[] { (byte) 0xCD, (byte) 0x80, (byte) 0x00 }
        ),
        Arguments.of( // 6
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 12,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 0, 8,
            new byte[] { (byte) 0xDE, (byte) 0x00, (byte) 0x00 }
        ),
        Arguments.of( // 7
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 12,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 0, 9,
            new byte[] { (byte) 0xDE, (byte) 0x80, (byte) 0x00 }
        ),
        Arguments.of( // 8
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 0,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 8, 8,
            new byte[] { (byte) 0x00, (byte) 0xAB, (byte) 0x00 }
        ),
        Arguments.of( // 9
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 0,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 8, 9,
            new byte[] { (byte) 0x00, (byte) 0xAB, (byte) 0x80 }
        ),
        Arguments.of( // 10
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 0,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 12, 8,
            new byte[] { (byte) 0x00, (byte) 0x0A, (byte) 0xB0 }
        ),
        Arguments.of( // 11
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 0,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 12, 9,
            new byte[] { (byte) 0x00, (byte) 0x0A, (byte) 0xB8 }
        ),
        Arguments.of( // 12
            new byte[] { (byte) 0x3B, (byte) 0xCD, (byte) 0xEF }, 1,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 2, 7,
            new byte[] { (byte) 0x1D, (byte) 0x80, (byte) 0x00 }
        ),
        Arguments.of( // 13
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 7,
            new byte[] { (byte) 0x00, (byte) 0x00, (byte) 0x00 }, 5, 9,
            new byte[] { (byte) 0x07, (byte) 0x34, (byte) 0x00 }
        ),
        Arguments.of( // 14
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 8,
            new byte[] { (byte) 0xFE, (byte) 0xDC, (byte) 0xBA }, 0, 8,
            new byte[] { (byte) 0xCD, (byte) 0xDC, (byte) 0xBA }
        ),
        Arguments.of( // 15
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 0,
            new byte[] { (byte) 0xFE, (byte) 0xDC, (byte) 0xBA }, 8, 8,
            new byte[] { (byte) 0xFE, (byte) 0xAB, (byte) 0xBA }
        ),
        Arguments.of( // 16
            new byte[] { (byte) 0x3B, (byte) 0xCD, (byte) 0xEF }, 1,
            new byte[] { (byte) 0xFE, (byte) 0x3F, (byte) 0xFF }, 2, 7,
            new byte[] { (byte) 0xDD, (byte) 0xBF, (byte) 0xFF }
        ),
        Arguments.of( // 17
            new byte[] { (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, 7,
            new byte[] { (byte) 0xFE, (byte) 0xDF, (byte) 0xFF }, 5, 9,
            new byte[] { (byte) 0xFF, (byte) 0x37, (byte) 0xFF }
        ),
        Arguments.of( // 18
            new byte[] { (byte) 0xAB }, 0,
            new byte[] { (byte) 0x00 }, 0, 8,
            new byte[] { (byte) 0xAB }
        ),
        Arguments.of( // 19
            new byte[] { (byte) 0xAB }, 4,
            new byte[] { (byte) 0x00 }, 0, 4,
            new byte[] { (byte) 0xB0 }
        ),
        Arguments.of( // 20
            new byte[] { (byte) 0xAB }, 0,
            new byte[] { (byte) 0x00 }, 4, 4,
            new byte[] { (byte) 0x0A }
        )
    );
  }

  @ParameterizedTest
  @MethodSource("extractIntoProvider")
  void testExtractInto(byte[] in, long inFromBit, byte[] out, long outFromBit,
                       long bitCount, byte[] expected) {
    byte[] actual = Arrays.copyOf(out, out.length);
    Bits.extractBitsInto(in, inFromBit, actual, outFromBit, bitCount);

    log.info("""

            In        : {}
            InFromBit : {}
            Out       : {}
            OutFromBit: {}
            BitCount  : {}
            Expected  : {}
            Actual    : {}
            """,
        Bits.toBinaryString(in), inFromBit,
        Bits.toBinaryString(out), outFromBit, bitCount,
        Bits.toBinaryString(expected),
        Bits.toBinaryString(actual));

    assertThat(actual)
        .containsExactly(expected);
  }

  // endregion --- Slicing & permuting & merging ---

  // region --- PACKING byte[] -> int/long ---

  // TODO

  // endregion --- PACKING byte[] -> int/long ---

  // region --- UNPACKING int/long -> byte[] ---

  // TODO

  // endregion --- UNPACKING int/long -> byte[] ---

  // region --- REPACKING byte[] <-> int[] ---

  // TODO

  // endregion --- REPACKING byte[] <-> int[] ---

}
