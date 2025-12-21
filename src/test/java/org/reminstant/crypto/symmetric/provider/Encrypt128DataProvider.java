package org.reminstant.crypto.symmetric.provider;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigInteger;
import java.util.Collection;
import java.util.List;
import java.util.stream.Stream;

public class Encrypt128DataProvider extends AbstractCartesianEncryptDataProvider {

  private static final Logger log = LoggerFactory.getLogger(Encrypt128DataProvider.class);
  private final boolean include128keys;
  private final boolean include192keys;
  private final boolean include256keys;

  public Encrypt128DataProvider(DataProviderOption... options) {
    boolean include128keysLocal = false;
    boolean include192keysLocal = false;
    boolean include256keysLocal = false;

    for (DataProviderOption option : options) {
      switch (option) {
        case INCLUDE_128_BIT_KEYS -> include128keysLocal = true;
        case INCLUDE_192_BIT_KEYS -> include192keysLocal = true;
        case INCLUDE_256_BIT_KEYS -> include256keysLocal = true;
        default -> log.warn("Unsuitable option was applied - {}", option);
      }
    }

    this.include128keys = include128keysLocal;
    this.include192keys = include192keysLocal;
    this.include256keys = include256keysLocal;
  }

  @Override
  protected Stream<Object> provideKeys() {
    Stream.Builder<List<byte[]>> builder = Stream.builder();

    if (include128keys) {
      builder.add(List.of(
          new byte[] {
              (byte) 0x96, (byte) 0xD9, (byte) 0xA2, (byte) 0xAF, (byte) 0xE6, (byte) 0x7F, (byte) 0xA6, (byte) 0xCB,
              (byte) 0x0A, (byte) 0x42, (byte) 0xF7, (byte) 0xC2, (byte) 0x68, (byte) 0xBC, (byte) 0xC8, (byte) 0xF6,
          },
          new byte[] {
              (byte) 0xD9, (byte) 0x6F, (byte) 0xFF, (byte) 0x5F, (byte) 0xA7, (byte) 0x51, (byte) 0xC2, (byte) 0xB3,
              (byte) 0x7F, (byte) 0x3D, (byte) 0xB9, (byte) 0x8B, (byte) 0xA4, (byte) 0x9E, (byte) 0x13, (byte) 0x32,
          },
          new byte[] {
              (byte) 0x30, (byte) 0x35, (byte) 0x34, (byte) 0x1F, (byte) 0x56, (byte) 0xBD, (byte) 0x06, (byte) 0xFF,
              (byte) 0xEA, (byte) 0x04, (byte) 0x5F, (byte) 0x63, (byte) 0x01, (byte) 0xB3, (byte) 0xEA, (byte) 0x5C,
          }
      ));
    }

    if (include192keys) {
      builder.add(List.of(
          new byte[] {
              (byte) 0xF0, (byte) 0x16, (byte) 0x98, (byte) 0x39, (byte) 0xF1, (byte) 0x3D, (byte) 0x27, (byte) 0x6D,
              (byte) 0x5E, (byte) 0xA3, (byte) 0x49, (byte) 0x03, (byte) 0xD5, (byte) 0xAB, (byte) 0x17, (byte) 0xAB,
              (byte) 0xCB, (byte) 0x3A, (byte) 0xE2, (byte) 0x75, (byte) 0x91, (byte) 0x99, (byte) 0xEF, (byte) 0x59,
          },
          new byte[] {
              (byte) 0x7A, (byte) 0xEE, (byte) 0x3A, (byte) 0xDA, (byte) 0xB1, (byte) 0x81, (byte) 0x33, (byte) 0x84,
              (byte) 0x2B, (byte) 0xCE, (byte) 0x75, (byte) 0x31, (byte) 0x96, (byte) 0x17, (byte) 0x0D, (byte) 0xC4,
              (byte) 0xB2, (byte) 0x81, (byte) 0xEB, (byte) 0x48, (byte) 0x9E, (byte) 0x02, (byte) 0x8C, (byte) 0xE7,
          },
          new byte[] {
              (byte) 0x96, (byte) 0x3F, (byte) 0x67, (byte) 0x59, (byte) 0x62, (byte) 0xAB, (byte) 0xEB, (byte) 0x18,
              (byte) 0x4E, (byte) 0x79, (byte) 0x21, (byte) 0xF1, (byte) 0x37, (byte) 0x77, (byte) 0xFF, (byte) 0xC0,
              (byte) 0xE7, (byte) 0x06, (byte) 0xB2, (byte) 0x04, (byte) 0xF2, (byte) 0x83, (byte) 0xFB, (byte) 0x77,
          }
      ));
    }

    if (include256keys) {
      builder.add(List.of(
          new byte[] {
              (byte) 0xA8, (byte) 0x9E, (byte) 0x2A, (byte) 0x5B, (byte) 0x69, (byte) 0x20, (byte) 0xB7, (byte) 0xDD,
              (byte) 0xD5, (byte) 0x94, (byte) 0x30, (byte) 0x73, (byte) 0x43, (byte) 0x8B, (byte) 0x7B, (byte) 0x52,
              (byte) 0xFB, (byte) 0xD7, (byte) 0x00, (byte) 0xF9, (byte) 0x50, (byte) 0xB6, (byte) 0xFC, (byte) 0xD1,
              (byte) 0x9B, (byte) 0xC9, (byte) 0x8B, (byte) 0xFC, (byte) 0x4B, (byte) 0x5E, (byte) 0x97, (byte) 0xAC,
          },
          new byte[] {
              (byte) 0x08, (byte) 0xF4, (byte) 0x5B, (byte) 0xCD, (byte) 0x62, (byte) 0x4E, (byte) 0xFE, (byte) 0x0C,
              (byte) 0xDF, (byte) 0xE3, (byte) 0x05, (byte) 0x3D, (byte) 0x58, (byte) 0x18, (byte) 0x1B, (byte) 0x7B,
              (byte) 0xB9, (byte) 0x1B, (byte) 0xD4, (byte) 0x72, (byte) 0x33, (byte) 0xF9, (byte) 0x9E, (byte) 0x6D,
              (byte) 0xBB, (byte) 0xC5, (byte) 0x9A, (byte) 0x23, (byte) 0x88, (byte) 0xF0, (byte) 0x48, (byte) 0x64,
          },
          new byte[] {
              (byte) 0xC8, (byte) 0x87, (byte) 0x58, (byte) 0x3B, (byte) 0x14, (byte) 0x65, (byte) 0xA7, (byte) 0xD5,
              (byte) 0x70, (byte) 0x2A, (byte) 0xFE, (byte) 0x0D, (byte) 0x2C, (byte) 0x99, (byte) 0x83, (byte) 0x04,
              (byte) 0x14, (byte) 0x2D, (byte) 0xC3, (byte) 0xDC, (byte) 0xE7, (byte) 0x06, (byte) 0x1E, (byte) 0x34,
              (byte) 0x58, (byte) 0xDA, (byte) 0x72, (byte) 0x9D, (byte) 0xBC, (byte) 0x31, (byte) 0xA5, (byte) 0x8A,
          }
      ));
    }

    return builder.build().flatMap(Collection::stream);
  }

  @Override
  protected Stream<byte[]> provideIVs() {
    return Stream.of(
        new byte[] {
            (byte) 0x89, (byte) 0x01, (byte) 0x37, (byte) 0x23, (byte) 0xA0, (byte) 0xB1, (byte) 0x99, (byte) 0xE4,
            (byte) 0xDE, (byte) 0x73, (byte) 0x23, (byte) 0x5A, (byte) 0x5B, (byte) 0x52, (byte) 0x8F, (byte) 0x8B,
        },
        new byte[] {
            (byte) 0xC2, (byte) 0x5E, (byte) 0xFC, (byte) 0x27, (byte) 0x8D, (byte) 0xED, (byte) 0xB8, (byte) 0x35,
            (byte) 0xA3, (byte) 0x34, (byte) 0x80, (byte) 0x56, (byte) 0x23, (byte) 0x3A, (byte) 0x75, (byte) 0xE5,
        },
        new byte[] {
            (byte) 0x82, (byte) 0x03, (byte) 0xFC, (byte) 0xA2, (byte) 0xF4, (byte) 0x28, (byte) 0xFC, (byte) 0x92,
            (byte) 0x09, (byte) 0x40, (byte) 0xE5, (byte) 0x40, (byte) 0x63, (byte) 0xF3, (byte) 0x63, (byte) 0xB5,
        },
        new byte[] {
            (byte) 0x3F, (byte) 0xF2, (byte) 0x93, (byte) 0xA0, (byte) 0xDE, (byte) 0x3F, (byte) 0x07, (byte) 0x9B,
            (byte) 0x0E, (byte) 0x51, (byte) 0x7B, (byte) 0x2C, (byte) 0xF4, (byte) 0x28, (byte) 0x2C, (byte) 0xFC,
        },
        new byte[] {
            (byte) 0xB3, (byte) 0x58, (byte) 0x98, (byte) 0x6D, (byte) 0xA4, (byte) 0xAB, (byte) 0xD7, (byte) 0x5C,
            (byte) 0x13, (byte) 0x48, (byte) 0x67, (byte) 0x68, (byte) 0x34, (byte) 0x90, (byte) 0x53, (byte) 0xD4,
        },
        new byte[] {
            (byte) 0x9C, (byte) 0xBD, (byte) 0xE5, (byte) 0x4F, (byte) 0x3F, (byte) 0xC6, (byte) 0x14, (byte) 0x87,
            (byte) 0xF9, (byte) 0xDB, (byte) 0xB2, (byte) 0x46, (byte) 0x14, (byte) 0xEB, (byte) 0xEA, (byte) 0x48,
        },
        new byte[] {
            (byte) 0x24, (byte) 0x76, (byte) 0x72, (byte) 0x7A, (byte) 0xC4, (byte) 0x03, (byte) 0xDC, (byte) 0x0F,
            (byte) 0x54, (byte) 0xF4, (byte) 0x82, (byte) 0x74, (byte) 0x72, (byte) 0xD6, (byte) 0x4A, (byte) 0x1F,
        },
        new byte[] {
            (byte) 0x25, (byte) 0xA1, (byte) 0x14, (byte) 0x82, (byte) 0x13, (byte) 0x28, (byte) 0xC2, (byte) 0x06,
            (byte) 0x4D, (byte) 0x0C, (byte) 0x60, (byte) 0x18, (byte) 0x0B, (byte) 0x9D, (byte) 0x77, (byte) 0x37,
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
