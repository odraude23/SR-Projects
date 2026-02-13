# Vulnerability Fixes

This document provides proposed solutions for the 3 main security vulnerabilities identified in the snAke game.

---

## **VULNERABILITY #1: INTEGER UNDERFLOW**

### Location
`GameController.java:280`

### Vulnerable Code
```java
else if(lastKey == KeyEvent.VK_UP) {
    if(this.applesAmount < 3) this.applesAmount++;
} else if(lastKey == KeyEvent.VK_DOWN) {
    this.applesAmount--;  // NO LOWER BOUND CHECK
}
```

### Proposed Fix
```java
else if(lastKey == KeyEvent.VK_UP) {
    if(this.applesAmount < 3) this.applesAmount++;
} else if(lastKey == KeyEvent.VK_DOWN) {
    if(this.applesAmount > 1) this.applesAmount--;  // Add lower bound check
}
```

### Explanation
- Add a symmetric lower bound check (minimum value of 1)
- Prevents applesAmount from going negative
- Prevents integer underflow and potential wraparound to `Integer.MAX_VALUE`
- Maintains consistent validation pattern with the upper bound check

### Alternative Fix (More Robust)
```java
else if(lastKey == KeyEvent.VK_UP) {
    this.applesAmount = Math.min(3, this.applesAmount + 1);
} else if(lastKey == KeyEvent.VK_DOWN) {
    this.applesAmount = Math.max(1, this.applesAmount - 1);
}
```

This approach uses `Math.max()` and `Math.min()` for clearer intent and prevents any possibility of out-of-range values.

---

## **VULNERABILITY #2: DENIAL OF SERVICE (INFINITE LOOP)**

### Location
`GameLogicUtils.java:44-50`

### Vulnerable Code
```java
public static void addApples(List<int[]> apples, int[][] map, int applesAmount, int mapSize) {
    for (int i = 0; i < applesAmount; i++) {
        int x, y;
        do {
            x = 1 + (int) (Math.random() * (mapSize - 2));
            y = 1 + (int) (Math.random() * (mapSize - 2));
        } while (map[x][y] != 0);  // INFINITE LOOP if no empty cells

        apples.add(new int[]{x, y});
    }
}
```

### Proposed Fix (Option 1: Maximum Attempts)
```java
public static void addApples(List<int[]> apples, int[][] map, int applesAmount, int mapSize) {
    for (int i = 0; i < applesAmount; i++) {
        int x, y;
        int attempts = 0;
        int maxAttempts = 100;  // Reasonable limit for 10x10 grid

        do {
            x = 1 + (int) (Math.random() * (mapSize - 2));
            y = 1 + (int) (Math.random() * (mapSize - 2));
            attempts++;

            // Exit if we can't find a spot after max attempts
            if (attempts >= maxAttempts) {
                return;  // Stop trying to add more apples
            }
        } while (map[x][y] != 0);

        apples.add(new int[]{x, y});
    }
}
```

### Proposed Fix (Option 2: Pre-check Empty Cells - Best Approach)
```java
public static void addApples(List<int[]> apples, int[][] map, int applesAmount, int mapSize) {
    // ✓ Collect all empty cells first
    List<int[]> emptyCells = new ArrayList<>();
    for (int x = 1; x < mapSize - 1; x++) {
        for (int y = 1; y < mapSize - 1; y++) {
            if (map[x][y] == 0) {
                emptyCells.add(new int[]{x, y});
            }
        }
    }

    // ✓ Only spawn as many apples as there are empty cells
    int applestoSpawn = Math.min(applesAmount, emptyCells.size());

    for (int i = 0; i < applestoSpawn; i++) {
        // ✓ Pick a random empty cell and remove it from the list
        int randomIndex = (int) (Math.random() * emptyCells.size());
        int[] position = emptyCells.remove(randomIndex);
        apples.add(position);
    }
}
```

### Explanation
- **Option 1** adds a maximum retry limit to prevent infinite loops
- **Option 2** (recommended) eliminates the possibility of infinite loops entirely by:
  - Pre-collecting all available empty cells
  - Only spawning as many apples as there are available spots
  - Using random selection from the known-empty cells
- Option 2 is more efficient and guaranteed to terminate

---

## **VULNERABILITY #3: INTEGER OVERFLOW (TIME DISPLAY)**

### Location
`GamePanel.java:116`

### Vulnerable Code
```java
g.drawString("TIME PLAYED: " + (int)(this.controller.getTimePlayed() / 1000) / 1000000 + " seconds", 180, 460);
//                              ^^^^^ OVERFLOW after 35.79 minutes
```

### Proposed Fix
```java
g.drawString("TIME PLAYED: " + (this.controller.getTimePlayed() / 1_000_000_000) + " seconds", 180, 460);
//                              Keep as long, divide directly to seconds
```

### Explanation
- Remove the premature `(int)` cast that causes overflow
- Perform division on `long` type throughout the calculation
- `getTimePlayed()` returns nanoseconds as `long`
- Divide by 1,000,000,000 (1 billion) to convert nanoseconds → seconds
- Result stays as `long` and gets auto-converted to `String` without overflow
- This works correctly for gameplay sessions up to 292 years (Long.MAX_VALUE nanoseconds)

### Alternative Fix (With Formatting)
```java
long secondsPlayed = this.controller.getTimePlayed() / 1_000_000_000;
g.drawString("TIME PLAYED: " + secondsPlayed + " seconds", 180, 460);
```

This makes the calculation more explicit and easier to read.

### Why the Original Failed
```
getTimePlayed() returns: 3,000,000,000,000 nanoseconds (50 minutes)
÷ 1000 = 3,000,000,000 microseconds (still fits in long)
(int) cast = -1,294,967,296 (OVERFLOW! Integer.MAX_VALUE is 2,147,483,647)
÷ 1,000,000 = -1 seconds (displayed incorrectly)
```

---

## **Summary**

| Vulnerability | Type | Severity | Fix Complexity |
|--------------|------|----------|----------------|
| Integer Underflow (applesAmount) | Input Validation | HIGH | Easy - Add 1 line |
| Infinite Loop DoS | Algorithmic | CRITICAL | Medium - Refactor method |
| Integer Overflow (Time) | Arithmetic | MEDIUM | Easy - Remove cast |

All three vulnerabilities have straightforward fixes that maintain the game's functionality while eliminating the security risks.
