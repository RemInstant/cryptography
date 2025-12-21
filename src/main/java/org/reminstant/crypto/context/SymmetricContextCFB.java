package org.reminstant.crypto.context;

import org.reminstant.crypto.Bits;
import org.reminstant.crypto.SymmetricEncryptor;

import java.util.concurrent.ExecutorService;

public class SymmetricContextCFB extends AbstractSymmetricContext {

  private final byte[] initVector;

  public SymmetricContextCFB(SymmetricEncryptor encryptor, Padding paddingMode, byte[] initVector) {
    this(encryptor, paddingMode, initVector, DEFAULT_EXECUTOR);
  }

  public SymmetricContextCFB(SymmetricEncryptor encryptor, Padding paddingMode,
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
      byte[] cipher = Bits.xor(msg, encryptor.encrypt(prevCipher));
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
      byte[] msg = Bits.xor(cipher, encryptor.encrypt(prevCipher));
      messageWriter.writeBlock(i, msg);
      incrementProgressIfPresent(progress);
    }, blockCount);
  }
}
