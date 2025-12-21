package org.reminstant.crypto.symmetric.provider;

import java.math.BigInteger;
import java.util.stream.Stream;

public class EncryptDESDataProvider extends AbstractCartesianEncryptDataProvider {

  @Override
  protected Stream<Object> provideKeys() {
    return Stream.of(
        new byte[] { (byte) 0x4B, (byte) 0x05, (byte) 0xCA, (byte) 0xFD, (byte) 0x93, (byte) 0xE3, (byte) 0x15 },
        new byte[] { (byte) 0x91, (byte) 0xFF, (byte) 0xFD, (byte) 0x04, (byte) 0xDA, (byte) 0xC5, (byte) 0xE4 },
        new byte[] { (byte) 0x6E, (byte) 0x27, (byte) 0xF7, (byte) 0x83, (byte) 0x4E, (byte) 0xEB, (byte) 0xDB },
        new byte[] { (byte) 0x3B, (byte) 0x70, (byte) 0xA0, (byte) 0xE8, (byte) 0x7E, (byte) 0x9A, (byte) 0x8E },
        new byte[] { (byte) 0x59, (byte) 0x06, (byte) 0x80, (byte) 0xC0, (byte) 0x2E, (byte) 0xC2, (byte) 0x92 },
        new byte[] { (byte) 0x6F, (byte) 0xA1, (byte) 0x99, (byte) 0x53, (byte) 0xFA, (byte) 0x82, (byte) 0x58 },
        new byte[] { (byte) 0x87, (byte) 0xAC, (byte) 0xE7, (byte) 0x29, (byte) 0x52, (byte) 0x72, (byte) 0xBF },
        new byte[] { (byte) 0x52, (byte) 0xB6, (byte) 0x43, (byte) 0xC9, (byte) 0xB3, (byte) 0x29, (byte) 0xDD },
        new byte[] { (byte) 0x9B, (byte) 0x10, (byte) 0x66, (byte) 0xA5, (byte) 0xDB, (byte) 0x1D, (byte) 0xC0 },
        new byte[] { (byte) 0x97, (byte) 0x01, (byte) 0x20, (byte) 0xF7, (byte) 0x7D, (byte) 0x04, (byte) 0x24 },
        new byte[] { (byte) 0xB0, (byte) 0x2B, (byte) 0xCD, (byte) 0xE3, (byte) 0x06, (byte) 0x8E, (byte) 0x11 }
    );
  }

  @Override
  protected Stream<byte[]> provideIVs() {
    return Stream.of(
        new byte[] {
            (byte) 0xE6, (byte) 0x7F, (byte) 0xF9, (byte) 0xAF,
            (byte) 0x07, (byte) 0xCE, (byte) 0x24, (byte) 0xB9,
        },
        new byte[] {
            (byte) 0x25, (byte) 0x15, (byte) 0x98, (byte) 0xCF,
            (byte) 0x95, (byte) 0x6F, (byte) 0xFD, (byte) 0x0F,
        },
        new byte[] {
            (byte) 0x43, (byte) 0xA9, (byte) 0x84, (byte) 0xBD,
            (byte) 0xA7, (byte) 0xF9, (byte) 0x7E, (byte) 0x98,
        },
        new byte[] {
            (byte) 0x40, (byte) 0xC2, (byte) 0xE8, (byte) 0xBB,
            (byte) 0x0A, (byte) 0x16, (byte) 0x87, (byte) 0x4D,
        },
        new byte[] {
            (byte) 0x91, (byte) 0xA2, (byte) 0x5A, (byte) 0x83,
            (byte) 0xE7, (byte) 0x28, (byte) 0xA9, (byte) 0x3F,
        },
        new byte[] {
            (byte) 0x13, (byte) 0x3D, (byte) 0xB0, (byte) 0x79,
            (byte) 0x69, (byte) 0xB3, (byte) 0xC8, (byte) 0x45,
        },
        new byte[] {
            (byte) 0xCD, (byte) 0x57, (byte) 0x96, (byte) 0x95,
            (byte) 0xB3, (byte) 0xC5, (byte) 0xCA, (byte) 0x13,
        },
        new byte[] {
            (byte) 0x9A, (byte) 0x63, (byte) 0x79, (byte) 0x09,
            (byte) 0xD5, (byte) 0xAF, (byte) 0x57, (byte) 0xED,
        }
    );
  }

  @Override
  protected Stream<BigInteger> provideDeltas() {
    return Stream.of(
        new BigInteger("0CB803D5AB15D23E", 16),
        new BigInteger("D4B7538FA95D9E8F", 16),
        new BigInteger("8837E85E8F4DD256", 16),
        new BigInteger("89067935879CF65C", 16),
        new BigInteger("2E72E9AC777404B0", 16),
        new BigInteger("C9CAF4253EEFA1B7", 16),
        new BigInteger("00B3DAA3C7110D2D", 16),
        new BigInteger("ECA2FA29F1AB2AF0", 16),
        new BigInteger("FFFFFFFFFFFFFFFF", 16),
        new BigInteger("F000000000000000", 16)
    );
  }
}
