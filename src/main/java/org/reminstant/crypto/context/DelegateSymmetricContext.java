package org.reminstant.crypto.context;

import org.reminstant.concurrent.ChainableFuture;
import org.reminstant.crypto.SymmetricContext;

import java.io.IOException;

public class DelegateSymmetricContext implements SymmetricContext {

  private final SymmetricContext delegateContext;

  public DelegateSymmetricContext(SymmetricContext delegateContext) {
    this.delegateContext = delegateContext;
  }

  @Override
  public byte[] encrypt(byte[] message) {
    return delegateContext.encrypt(message);
  }

  @Override
  public byte[] encrypt(String inputFilename) throws IOException {
    return delegateContext.encrypt(inputFilename);
  }

  @Override
  public void encrypt(byte[] message, String outputFilename) throws IOException {
    delegateContext.encrypt(message, outputFilename);
  }

  @Override
  public void encrypt(String inputFilename, String outputFilename) throws IOException {
    delegateContext.encrypt(inputFilename, outputFilename);
  }

  @Override
  public byte[] decrypt(byte[] cipher) {
    return delegateContext.decrypt(cipher);
  }

  @Override
  public byte[] decrypt(String inputFilename) throws IOException {
    return delegateContext.decrypt(inputFilename);
  }

  @Override
  public void decrypt(byte[] cipher, String outputFilename) throws IOException {
    delegateContext.decrypt(cipher, outputFilename);
  }

  @Override
  public void decrypt(String inputFilename, String outputFilename) throws IOException {
    delegateContext.decrypt(inputFilename, outputFilename);
  }

  @Override
  public ChainableFuture<byte[]> encryptAsync(byte[] message) {
    return delegateContext.encryptAsync(message);
  }

  @Override
  public ChainableFuture<byte[]> encryptAsync(String inputFilename) throws IOException {
    return delegateContext.encryptAsync(inputFilename);
  }

  @Override
  public ChainableFuture<Void> encryptAsync(byte[] message, String outputFilename) throws IOException {
    return delegateContext.encryptAsync(message, outputFilename);
  }

  @Override
  public ChainableFuture<Void> encryptAsync(String inputFilename, String outputFilename) throws IOException {
    return delegateContext.encryptAsync(inputFilename, outputFilename);
  }

  @Override
  public ChainableFuture<byte[]> decryptAsync(byte[] cipher) {
    return delegateContext.decryptAsync(cipher);
  }

  @Override
  public ChainableFuture<byte[]> decryptAsync(String inputFilename) throws IOException {
    return delegateContext.decryptAsync(inputFilename);
  }

  @Override
  public ChainableFuture<Void> decryptAsync(byte[] cipher, String outputFilename) throws IOException {
    return delegateContext.decryptAsync(cipher, outputFilename);
  }

  @Override
  public ChainableFuture<Void> decryptAsync(String inputFilename, String outputFilename) throws IOException {
    return delegateContext.decryptAsync(inputFilename, outputFilename);
  }
}
