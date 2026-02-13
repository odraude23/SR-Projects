## MAIN 3 VULNERABILITIES:

```java
1. INTEGER UNDERFLOW - No Lower Bound Check on applesAmount

  Location: GameController.java:280
  Status: ✓ CONFIRMED

  Code:
  else if(lastKey == KeyEvent.VK_DOWN) {
      this.applesAmount--;  // NO MINIMUM CHECK!
  }

  Detailed Explanation:
  - Line 278 has an upper bound check: if(this.applesAmount < 3) this.applesAmount++;
  - Line 280 has NO lower bound check
  - Pressing DOWN repeatedly will decrement applesAmount into negative values
  - After reaching Integer.MIN_VALUE (-2,147,483,648), one more decrement causes wraparound to Integer.MAX_VALUE (2,147,483,647)
  - If applesAmount wraps to a huge positive number, calling addApples() with billions as the count will hang the game (ties into vulnerability #2)

  Impact: Input validation failure, potential DoS
  ```

  ```java
2. DENIAL OF SERVICE - Infinite Loop in Apple Spawning

  Location: GameLogicUtils.java:44-50
  Status: ✓ CONFIRMED

  Code:
  public static void addApples(List<int[]> apples, int[][] map, int applesAmount, int mapSize) {
      for (int i = 0; i < applesAmount; i++) {
          int x, y;
          do {
              x = 1 + (int) (Math.random() * (mapSize - 2));
              y = 1 + (int) (Math.random() * (mapSize - 2));
          } while (map[x][y] != 0);  // INFINITE LOOP if no empty cells!

          apples.add(new int[]{x, y});
      }
  }

  Detailed Explanation:
  - Apple spawning range with MAP_SIZE=10: x,y ∈ [1,8] = 64 possible cells
  - The do-while loop searches for an empty cell (map[x][y] == 0)
  - No timeout or maximum attempts - if all cells in range [1,8] are occupied, the loop runs forever
  - This occurs when: snake length + existing apples + 1 ≥ 64 cells
  - When you eat an apple with a nearly-full board, the game calls addApples() and HANGS PERMANENTLY

  Impact: Application-level Denial of Service (complete freeze)```

  ```java
3. INTEGER OVERFLOW - Time Display Calculation

  Location: GamePanel.java:116
  Status: ✓ CONFIRMED - This is a REAL vulnerability

  Code:
  g.drawString("TIME PLAYED: " + (int)(this.controller.getTimePlayed() / 1000) / 1000000 + " seconds", 180, 460);

  Detailed Explanation:
  - getTimePlayed() returns nanoseconds as a long
  - Division by 1000: nanoseconds → microseconds (still long)
  - (int) cast: microseconds cast to int - OVERFLOW POINT
  - Division by 1000000: converts to seconds

  Overflow Calculation:
  - Integer.MAX_VALUE = 2,147,483,647
  - When microseconds > 2,147,483,647, the cast overflows
  - 2,147,483,647 microseconds = 2,147.48 seconds = 35.79 minutes

  Impact:
  - After playing for ~36 minutes, the time display wraps to negative values
  - After more time, it can wrap multiple times showing completely incorrect values
  - This is an integer overflow vulnerability affecting data integrity```


  ## ADDITIONAL VULNERABILITIES FOUND:

  ```java
4. Array Reference Mutation Bug

  Location: GameController.java:112

  Code:
  private int[] getNewHeadPosition(int[] oldHeadPosition, int lastKey){
      int[] newHeadPosition = oldHeadPosition;  // Just a reference, not a copy!
      ...
      switch (this.headDirection) {
          case UP: newHeadPosition[1]--; break;
          case DOWN: newHeadPosition[1]++; break;
          case LEFT: newHeadPosition[0]--; break;
          case RIGHT: newHeadPosition[0]++; break;
      }
      return newHeadPosition;
  }

  Explanation:
  The method creates a reference to the input array rather than creating a new array. When the switch statement modifies newHeadPosition, it also modifies oldHeadPosition since they point to the same object.
   This violates the principle of least surprise - a parameter named "old" shouldn't be modified. While it doesn't cause issues in the current code (because the parameter is a clone and not reused), this is
  a dangerous pattern that could lead to subtle bugs if the code is refactored.```

  ```java
5. Resource Leak - Improper Thread Interrupt Handling

  Location: GameController.java:207-209

  Code:
  @Override
  public void run() {
      while (true) {
          update();
          this.gamePanel.repaint();
          try {
              Thread.sleep(100);
          } catch (InterruptedException e) {
              e.printStackTrace();
          }
      }
  }

  Explanation:
  When InterruptedException is caught, the thread's interrupt status is cleared, but the code doesn't restore it or properly handle the interruption. This creates multiple issues:
  - Resource Leak: The game thread cannot be properly interrupted and shut down, leading to thread leakage
  - Infinite Loop Without Exit: The while(true) loop has no break condition, and since interrupts are swallowed, there's no way to stop the thread gracefully
  - Security Concern: In a larger application context, this prevents proper cleanup and can lead to resource exhaustion if multiple game instances are created

  The correct approach would be to either:
  - Restore the interrupt flag: Thread.currentThread().interrupt();
  - Or break out of the loop when interrupted
```

```java
6. Race Condition - Unsynchronized Field Access

  Location: GamePanel.java:47 and 59

  Code:
  // In KeyListener (runs on EDT)
  GamePanel.this.lastKeyCode = e.getKeyCode();

  // In game loop (runs on gameThread)
  int key = this.lastKeyCode;
  this.lastKeyCode = 0;

  Explanation:
  - lastKeyCode is accessed from two different threads without synchronization
  - KeyListener runs on Event Dispatch Thread (EDT)
  - Game loop runs on a separate game thread
  - Potential for lost key presses or reading inconsistent values (though low probability)

  Impact: Minor - potential for lost input events
  ```