package org.reminstant.crypto;

import org.reminstant.concurrent.ChainableFuture;

import java.io.IOException;

public interface SymmetricContext {

  byte[] encrypt(byte[] message);

  byte[] encrypt(String inputFilename) throws IOException;

  void encrypt(byte[] message, String outputFilename) throws IOException;

  void encrypt(String inputFilename, String outputFilename) throws IOException;

  byte[] decrypt(byte[] cipher);

  byte[] decrypt(String inputFilename) throws IOException;

  void decrypt(byte[] cipher, String outputFilename) throws IOException;

  void decrypt(String inputFilename, String outputFilename) throws IOException;

  ChainableFuture<byte[]> encryptAsync(byte[] message);

  ChainableFuture<byte[]> encryptAsync(String inputFilename) throws IOException;

  ChainableFuture<Void> encryptAsync(byte[] message, String outputFilename) throws IOException;

  ChainableFuture<Void> encryptAsync(String inputFilename, String outputFilename) throws IOException;

  ChainableFuture<byte[]> decryptAsync(byte[] cipher);

  ChainableFuture<byte[]> decryptAsync(String inputFilename) throws IOException;

  ChainableFuture<Void> decryptAsync(byte[] cipher, String outputFilename) throws IOException;

  ChainableFuture<Void> decryptAsync(String inputFilename, String outputFilename) throws IOException;

}
