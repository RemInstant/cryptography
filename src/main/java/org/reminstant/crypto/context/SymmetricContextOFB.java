package org.reminstant.crypto.context;

import org.reminstant.crypto.Bits;
import org.reminstant.crypto.SymmetricEncryptor;

import java.util.concurrent.ExecutorService;

public class SymmetricContextOFB extends AbstractSymmetricContext {

  private final byte[] initVector;

  public SymmetricContextOFB(SymmetricEncryptor encryptor, Padding paddingMode, byte[] initVector) {
    this(encryptor, paddingMode, initVector, DEFAULT_EXECUTOR);
  }

  public SymmetricContextOFB(SymmetricEncryptor encryptor, Padding paddingMode,
                             byte[] initVector, ExecutorService executor) {
    super(encryptor, paddingMode, executor);
    validateInitialVector(initVector);

    this.initVector = initVector;
  }

  @Override
  protected void encrypt(DataReader messageReader, DataWriter cipherWriter,
                         long blockCount, CryptoProgress<?> progress) {
    byte[] tmp = initVector;
    for (long i = 0; i < blockCount; ++i) {
      tmp = encryptor.encrypt(tmp);
      byte[] msg = messageReader.readBlock(i);
      byte[] cipher = Bits.xor(msg, tmp);
      cipherWriter.writeBlock(i, cipher);
      incrementProgressIfPresent(progress);
    }
  }

  @Override
  protected void decrypt(DataReader cipherReader, DataWriter messageWriter,
                         long blockCount, CryptoProgress<?> progress) {
    encrypt(cipherReader, messageWriter, blockCount, progress);
  }
}
