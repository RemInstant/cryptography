package org.reminstant.crypto.exception;

public class IllegalInitialVector extends RuntimeException {
  public IllegalInitialVector(int blockByteSize) {
    super("Initial vector must be of %d bytes".formatted(blockByteSize));
  }
}
