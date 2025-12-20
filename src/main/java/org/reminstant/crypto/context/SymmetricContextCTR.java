package org.reminstant.crypto.context;

import org.reminstant.crypto.SymmetricCryptoSystem;

import java.math.BigInteger;
import java.util.concurrent.ExecutorService;

public class SymmetricContextCTR extends DelegateSymmetricContext {

  public SymmetricContextCTR(SymmetricCryptoSystem cryptoSystem, Padding paddingMode, byte[] initVector) {
    super(new SymmetricContextRD(cryptoSystem, paddingMode, initVector, BigInteger.ONE));
  }

  public SymmetricContextCTR(SymmetricCryptoSystem cryptoSystem, Padding paddingMode,
                             byte[] initVector, ExecutorService executor) {
    super(new SymmetricContextRD(cryptoSystem, paddingMode, initVector, BigInteger.ONE, executor));
  }
}
