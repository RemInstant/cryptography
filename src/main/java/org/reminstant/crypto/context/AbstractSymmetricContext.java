package org.reminstant.crypto.context;

import org.reminstant.concurrent.ChainableFuture;
import org.reminstant.crypto.exception.IllegalCipherSize;
import org.reminstant.crypto.exception.IllegalInitialVector;
import org.reminstant.crypto.SymmetricContext;
import org.reminstant.crypto.SymmetricCryptoSystem;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.LongConsumer;
import java.util.stream.IntStream;

import static java.nio.file.StandardOpenOption.*;

public abstract class AbstractSymmetricContext implements SymmetricContext {

  private static final Logger LOGGER = LoggerFactory.getLogger(AbstractSymmetricContext.class);
  protected static final int DEFAULT_PARALLELISM = Runtime.getRuntime().availableProcessors();
  protected static final ExecutorService DEFAULT_EXECUTOR = Executors.newVirtualThreadPerTaskExecutor();

  private final ExecutorService executor;
  private final Padding paddingMode;

  protected final int blockByteSize;
  protected final SymmetricCryptoSystem cryptoSystem;

  protected AbstractSymmetricContext(SymmetricCryptoSystem cryptoSystem, Padding paddingMode) {
    this(cryptoSystem, paddingMode, DEFAULT_EXECUTOR);
  }

  protected AbstractSymmetricContext(SymmetricCryptoSystem cryptoSystem, Padding paddingMode,
                                     ExecutorService executor) {
    Objects.requireNonNull(cryptoSystem, "cryptoSystem cannot be null");
    Objects.requireNonNull(paddingMode, "paddingMode cannot be null");
    Objects.requireNonNull(executor, "executor cannot be null");
    if (cryptoSystem.getBlockByteSize() > paddingMode.getMaxSupportedBlockSize()) {
      throw new IllegalArgumentException(
          "Given crypto-system has block which byte size is too big for given padding");
    }
    this.cryptoSystem = cryptoSystem;
    this.paddingMode = paddingMode;
    this.executor = executor;
    this.blockByteSize = cryptoSystem.getBlockByteSize();
  }

  // region --- Public methods ---

  public byte[] encrypt(byte[] message) {
    return encryptInternal(message, null);
  }

  public byte[] encrypt(String inputFilename) throws IOException {
    return encryptInternal(inputFilename, null);
  }

  public void encrypt(byte[] message, String outputFilename) throws IOException {
    encryptInternal(message, outputFilename, null);
  }

  public void encrypt(String inputFilename, String outputFilename) throws IOException {
    encryptInternal(inputFilename, outputFilename, null);
  }

  public byte[] decrypt(byte[] cipher) {
    return decryptInternal(cipher, null);
  }

  public byte[] decrypt(String inputFilename) throws IOException {
    return decryptInternal(inputFilename, null);
  }

  public void decrypt(byte[] cipher, String outputFilename) throws IOException {
    decryptInternal(cipher, outputFilename, null);
  }

  public void decrypt(String inputFilename, String outputFilename) throws IOException {
    decryptInternal(inputFilename, outputFilename, null);
  }

  public ChainableFuture<byte[]> encryptAsync(byte[] message) {
    return ChainableFuture.supplyWeaklyAsync(() -> encryptInternal(message, null));
  }

  public ChainableFuture<byte[]> encryptAsync(String inputFilename) {
    return ChainableFuture.supplyWeaklyAsync(() -> encryptInternal(inputFilename, null));
  }

  public ChainableFuture<Void> encryptAsync(byte[] message, String outputFilename) {
    return ChainableFuture.runWeaklyAsync(() -> encryptInternal(message, outputFilename, null));
  }

  public ChainableFuture<Void> encryptAsync(String inputFilename, String outputFilename) {
    return ChainableFuture.runWeaklyAsync(() -> encryptInternal(inputFilename, outputFilename, null));
  }

  public ChainableFuture<byte[]> decryptAsync(byte[] cipher) {
    return ChainableFuture.supplyWeaklyAsync(() -> decryptInternal(cipher, null));
  }

  public ChainableFuture<byte[]> decryptAsync(String inputFilename) {
    return ChainableFuture.supplyWeaklyAsync(() -> decryptInternal(inputFilename, null));
  }

  public ChainableFuture<Void> decryptAsync(byte[] message, String outputFilename) {
    return ChainableFuture.runWeaklyAsync(() -> decryptInternal(message, outputFilename, null));
  }

  public ChainableFuture<Void> decryptAsync(String inputFilename, String outputFilename) {
    return ChainableFuture.runWeaklyAsync(() -> decryptInternal(inputFilename, outputFilename, null));
  }

  // endregion --- Public methods ---

  // region --- Methods to implement context ---

  protected abstract void encrypt(DataReader messageReader, DataWriter cipherWriter,
                                  long blockCount, CryptoProgress<?> progress);

  protected abstract void decrypt(DataReader cipherReader, DataWriter messageWriter,
                                  long blockCount, CryptoProgress<?> progress);

  // endregion --- Methods to implement context ---

  // region --- Utility methods for subclasses  ---

  protected void validateInitialVector(byte[] initVector) {
    Objects.requireNonNull(initVector, "initVector cannot be null");
    if (initVector.length != blockByteSize) {
      throw new IllegalInitialVector(blockByteSize);
    }
  }

  protected void operateParallel(LongConsumer taskPattern, long blockCount) {
    List<ChainableFuture<Void>> tasks = IntStream.range(0, DEFAULT_PARALLELISM)
        .mapToObj(k -> ChainableFuture.runWeaklyAsync(() -> {
          for (long i = k; i < blockCount && !Thread.currentThread().isInterrupted(); i += DEFAULT_PARALLELISM) {
            taskPattern.accept(i);
          }
        }, executor))
        .toList();

    ChainableFuture<Void> awaiter = ChainableFuture.awaitAllStronglyAsync(tasks, executor);
    try {
      awaiter.waitCompletion();
    } catch (InterruptedException e) {
      awaiter.cancel(true);
      Thread.currentThread().interrupt();
    }
  }

  protected void incrementProgressIfPresent(CryptoProgress<?> progress) {
    if (progress != null) {
      progress.incrementProcessedBlocksCount();
    }
  }

  // endregion --- Utility methods for subclasses  ---

  // region --- Internal encrypt/decrypt methods ---

  private byte[] encryptInternal(byte[] message, CryptoProgress<byte[]> progress) {
    int blockCount = (int) getCipherBlockCount(message.length);
    List<byte[]> blockList = Arrays.asList(new byte[blockCount][]);
    setupProgressIfPresent(progress, blockCount);
    encrypt(new ArrayDataReader(message), new ListCipherWriter(blockList), blockCount, progress);

    return convertBlockListToArray(blockList);
  }

  private byte[] encryptInternal(String inputFilename, CryptoProgress<byte[]> progress) throws IOException {
    try (FileChannel input = FileChannel.open(Path.of(inputFilename), READ)) {
      throwIfTooLargeFile(input.size());

      int blockCnt = (int) getCipherBlockCount(input.size());
      List<byte[]> blockList = Arrays.asList(new byte[blockCnt][]);
      setupProgressIfPresent(progress, blockCnt);
      encrypt(new FileDataReader(input), new ListCipherWriter(blockList), blockCnt, progress);

      return convertBlockListToArray(blockList);
    } catch (UncheckedIOException ex) {
      throw ex.getCause();
    }
  }

  private void encryptInternal(byte[] message, String outputFilename,
                               CryptoProgress<Void> progress) throws IOException {
    try (FileChannel output = FileChannel.open(Path.of(outputFilename), CREATE, WRITE)) {
      long blockCnt = getCipherBlockCount(message.length);
      setupProgressIfPresent(progress, blockCnt);
      encrypt(new ArrayDataReader(message), new FileCipherWriter(blockCnt, output), blockCnt, progress);
    } catch (UncheckedIOException ex) {
      throw ex.getCause();
    }
  }
  
  private void encryptInternal(String inputFilename, String outputFilename,
                               CryptoProgress<Void> progress) throws IOException {
    try (FileChannel input = FileChannel.open(Path.of(inputFilename), READ);
         FileChannel output = FileChannel.open(Path.of(outputFilename), CREATE, WRITE)) {
      long blockCount = getCipherBlockCount(input.size());
      setupProgressIfPresent(progress, blockCount);
      encrypt(new FileDataReader(input), new FileCipherWriter(blockCount, output), blockCount, progress);
    } catch (UncheckedIOException ex) {
      throw ex.getCause();
    }
  }

  private byte[] decryptInternal(byte[] cipher, CryptoProgress<byte[]> progress) {
    int blockCount = (int) getMessageBlockCount(cipher.length);
    List<byte[]> blockList = Arrays.asList(new byte[blockCount][]);
    setupProgressIfPresent(progress, blockCount);
    decrypt(new ArrayDataReader(cipher), new ListMessageWriter(blockList), blockCount, progress);

    return convertBlockListToArray(blockList);
  }

  private byte[] decryptInternal(String inputFilename, CryptoProgress<byte[]> progress) throws IOException {
    try (FileChannel input = FileChannel.open(Path.of(inputFilename), READ)) {
      throwIfTooLargeFile(input.size());

      int blockCnt = (int) getMessageBlockCount(input.size());
      List<byte[]> blockList = Arrays.asList(new byte[blockCnt][]);
      setupProgressIfPresent(progress, blockCnt);
      decrypt(new FileDataReader(input), new ListMessageWriter(blockList), blockCnt, progress);

      return convertBlockListToArray(blockList);
    } catch (UncheckedIOException ex) {
      throw ex.getCause();
    }
  }

  private void decryptInternal(byte[] cipher, String outputFilename,
                               CryptoProgress<Void> progress) throws IOException {
    try (FileChannel output = FileChannel.open(Path.of(outputFilename), CREATE, WRITE)) {
      long blockCnt = getMessageBlockCount(cipher.length);
      setupProgressIfPresent(progress, blockCnt);
      decrypt(new ArrayDataReader(cipher), new FileMessageWriter(output, blockCnt), blockCnt, progress);
    } catch (UncheckedIOException ex) {
      throw ex.getCause();
    }
  }

  private void decryptInternal(String inputFilename, String outputFilename,
                               CryptoProgress<Void> progress) throws IOException {
    try (FileChannel input = FileChannel.open(Path.of(inputFilename), READ);
         FileChannel output = FileChannel.open(Path.of(outputFilename), CREATE, WRITE)) {
      long blockCount = getMessageBlockCount(input.size());
      setupProgressIfPresent(progress, blockCount);
      decrypt(new FileDataReader(input), new FileMessageWriter(output, blockCount), blockCount, progress);
    } catch (UncheckedIOException ex) {
      throw ex.getCause();
    }
  }

  // endregion --- Internal encrypt/decrypt methods ---

  // region --- Block read/write classes ---

  protected interface DataReader {
    byte[] readBlock(long idx);
  }

  protected interface DataWriter {
    void writeBlock(long idx, byte[] block);
  }

  /** reads both message and cipher blocks from array */
  private class ArrayDataReader implements DataReader {
    private final byte[] data;

    public ArrayDataReader(byte[] data) {
      this.data = data;
    }

    @Override
    public byte[] readBlock(long idx) {
      int intIdx = (int) idx;
      int dataEnd = Math.min(blockByteSize * (intIdx + 1), data.length);
      byte[] block = Arrays.copyOfRange(data, blockByteSize * intIdx, dataEnd);
      return paddingMode.setPadding(block, blockByteSize);
    }
  }

  /** reads both message and cipher blocks from file */
  private class FileDataReader implements DataReader {
    private final FileChannel fileChannel;

    public FileDataReader(FileChannel fileChannel) {
      this.fileChannel = fileChannel;
    }

    @Override
    public byte[] readBlock(long idx) {
      try {
        int availBlockSize = Math.min((int) (fileChannel.size() - blockByteSize * idx), blockByteSize);
        byte[] block = new byte[availBlockSize];
        fileChannel.read(ByteBuffer.wrap(block), blockByteSize * idx);
        return paddingMode.setPadding(block, blockByteSize);
      } catch (IOException ex) {
        throw new UncheckedIOException("IOException occurred while reading from FileChannel", ex);
      }
    }
  }

  /** writes cipher blocks to array */
  @SuppressWarnings("InnerClassMayBeStatic")
  private class ListCipherWriter implements DataWriter {
    private final List<byte[]> data;

    public ListCipherWriter(List<byte[]> data) {
      this.data = data;
    }

    @Override
    public void writeBlock(long idx, byte[] block) {
      data.set((int) idx, block);
    }
  }

  /** writes message blocks to List */
  private class ListMessageWriter implements DataWriter {
    private final List<byte[]> data;

    public ListMessageWriter(List<byte[]> data) {
      this.data = data;
    }

    @Override
    public void writeBlock(long idx, byte[] block) {
      if (idx + 1 == data.size()) {
        block = paddingMode.clearPadding(block);
      }
      data.set((int) idx, block);
    }
  }

  /** writes cipher blocks to file */
  private class FileCipherWriter implements DataWriter {
    private final FileChannel fileChannel;

    public FileCipherWriter(long blockCount, FileChannel fileChannel) {
      this.fileChannel = fileChannel;
      try {
        fileChannel.truncate(Math.max(0, blockByteSize * blockCount));
      } catch (IOException ex) {
        throw new UncheckedIOException(ex.getMessage(), ex);
      }
    }

    @Override
    public void writeBlock(long idx, byte[] block) {
      try {
        int written = fileChannel.write(ByteBuffer.wrap(block), blockByteSize * idx);
        if (written != block.length) {
          LOGGER.error("Bad cipher write");
        }
      } catch (IOException ex) {
        throw new UncheckedIOException("IOException occurred while writing to FileChannel", ex);
      }
    }
  }

  /** writes message blocks to file */
  private class FileMessageWriter implements DataWriter {
    private final FileChannel fileChannel;
    private final long blockCount;

    public FileMessageWriter(FileChannel fileChannel, long blockCount) {
      this.fileChannel = fileChannel;
      this.blockCount = blockCount;
      try {
        fileChannel.truncate(Math.max(0, blockByteSize * (blockCount - 1)));
      } catch (IOException ex) {
        throw new UncheckedIOException(ex.getMessage(), ex);
      }
    }

    @Override
    public void writeBlock(long idx, byte[] block) {
      try {
        if (idx + 1 == blockCount) {
          block = paddingMode.clearPadding(block);
        }
        int written = fileChannel.write(ByteBuffer.wrap(block), blockByteSize * idx);
        if (written != block.length) {
          LOGGER.error("Bad message write");
        }
      } catch (IOException ex) {
        throw new UncheckedIOException("IOException occurred while writing to FileChannel", ex);
      }
    }
  }

  // endregion --- Block read/write classes ---

  // region --- Utility ---

  private void throwIfTooLargeFile(long fileLength) {
    if (fileLength > (long) Integer.MAX_VALUE * blockByteSize) {
      throw new IllegalArgumentException("File is too large to be encrypted (decrypted) into the memory");
    }
  }
  
  private long getMessageBlockCount(long cipherByteSize) {
    if (cipherByteSize % blockByteSize != 0) {
      throw new IllegalCipherSize(cipherByteSize, blockByteSize);
    }
    return cipherByteSize / blockByteSize;
  }

  private long getCipherBlockCount(long messageByteSize) {
    if (messageByteSize % blockByteSize != 0 && paddingMode.equals(Padding.NONE)) {
      throw new IllegalArgumentException("Given message requires padding that none-padding mode cannot provide");
    }
    if (paddingMode.isSetAlways()) {
      return messageByteSize / blockByteSize + 1;
    }
    if (messageByteSize % blockByteSize != 0) {
      return messageByteSize / blockByteSize + 1;
    } else {
      return messageByteSize / blockByteSize;
    }
  }

  private byte[] convertBlockListToArray(List<byte[]> blockList) {
    int resLength = blockList.size() * blockByteSize;
    if (!blockList.isEmpty()) {
      resLength += blockList.getLast().length - blockByteSize;
    }

    byte[] res = new byte[resLength];
    for (int i = 0; i < blockList.size(); ++i) {
      System.arraycopy(blockList.get(i), 0, res, i * blockByteSize, blockList.get(i).length);
    }
    return res;
  }

  private void setupProgressIfPresent(CryptoProgress<?> progress, long blockCount) {
    if (progress != null) {
      progress.setBlockCount(blockCount);
    }
  }

  // endregion --- Utility ---

}
