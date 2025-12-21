package org.reminstant.crypto.context;

import org.reminstant.crypto.SymmetricEncryptor;

import java.math.BigInteger;
import java.util.concurrent.ExecutorService;

public class SymmetricContextCTR extends DelegateSymmetricContext {

  public SymmetricContextCTR(SymmetricEncryptor encryptor, Padding paddingMode, byte[] initVector) {
    super(new SymmetricContextRD(encryptor, paddingMode, initVector, BigInteger.ONE));
  }

  public SymmetricContextCTR(SymmetricEncryptor encryptor, Padding paddingMode,
                             byte[] initVector, ExecutorService executor) {
    super(new SymmetricContextRD(encryptor, paddingMode, initVector, BigInteger.ONE, executor));
  }
}
