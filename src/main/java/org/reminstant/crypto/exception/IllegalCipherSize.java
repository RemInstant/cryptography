package org.reminstant.crypto.exception;

public class IllegalCipherSize extends RuntimeException {
  public IllegalCipherSize(long cipherByteSize, int blockByteSize) {
    super("Cipher byte length (%d) must be a multiple of block byte length (%d)"
        .formatted(cipherByteSize, blockByteSize));
  }
}
