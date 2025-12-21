package org.reminstant.crypto.context;

import org.reminstant.crypto.Bits;
import org.reminstant.crypto.SymmetricEncryptor;

import java.util.concurrent.ExecutorService;

public class SymmetricContextCBC extends AbstractSymmetricContext {

  private final byte[] initVector;

  public SymmetricContextCBC(SymmetricEncryptor encryptor, Padding paddingMode, byte[] initVector) {
    this(encryptor, paddingMode, initVector, DEFAULT_EXECUTOR);
  }

  public SymmetricContextCBC(SymmetricEncryptor encryptor, Padding paddingMode,
                             byte[] initVector, ExecutorService executor) {
    super(encryptor, paddingMode, executor);
    validateInitialVector(initVector);

    this.initVector = initVector;
  }

  @Override
  protected void encrypt(DataReader messageReader, DataWriter cipherWriter,
                         long blockCount, CryptoProgress<?> progress) {
    byte[] prevCipher = initVector;
    for (long i = 0; i < blockCount; ++i) {
      byte[] msg = messageReader.readBlock(i);
      byte[] cipher = encryptor.encrypt(Bits.xor(msg, prevCipher));
      cipherWriter.writeBlock(i, cipher);
      prevCipher = cipher;
      incrementProgressIfPresent(progress);
    }
  }

  @Override
  protected void decrypt(DataReader cipherReader, DataWriter messageWriter,
                         long blockCount, CryptoProgress<?> progress) {
    operateParallel(i -> {
      byte[] prevCipher = i > 0 ? cipherReader.readBlock(i - 1) : initVector;
      byte[] cipher = cipherReader.readBlock(i);
      byte[] message = Bits.xor(encryptor.decrypt(cipher), prevCipher);
      messageWriter.writeBlock(i, message);
      incrementProgressIfPresent(progress);
    }, blockCount);
  }
}
