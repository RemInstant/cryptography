package org.reminstant.crypto;

public interface SymmetricEncryptor {

  byte[] encrypt(byte[] data);

  byte[] decrypt(byte[] data);

  int getBlockByteSize();
}
