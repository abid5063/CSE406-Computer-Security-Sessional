
import random
from math import gcd

class ECDH:
    def __init__(self, k=128):
        self.k = k  
        self.p = self.generate_prime()
        self.a, self.b = self.generate_curve_params()
        self.G = self.generate_base_point()
    
    def is_prime(self, n, k=5):
       
        if n <= 1:
            return False
        elif n <= 3:
            return True
        elif n % 2 == 0:
            return False
        
        d = n - 1
        s = 0
        while d % 2 == 0:
            d //= 2
            s += 1
        
        for _ in range(k):
            a = random.randint(2, n - 2)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for __ in range(s - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True
    
    def generate_prime(self):
       
        lower = 1 << (self.k - 1)
        upper = (1 << self.k) - 1
        
        while True:
            p = random.randint(lower, upper)
            if p % 2 == 0:
                p += 1
            if self.is_prime(p):
                return p
    
    def generate_curve_params(self):
       
        while True:
            a = random.randint(0, self.p - 1)
            b = random.randint(0, self.p - 1)
            if (4 * pow(a, 3, self.p) + 27 * pow(b, 2, self.p)) % self.p != 0:
                return a, b
    
    def generate_base_point(self):
      
        while True:
            x = random.randint(0, self.p - 1)
            rhs = (pow(x, 3, self.p) + self.a * x + self.b) % self.p
            if pow(rhs, (self.p - 1) // 2, self.p) == 1:
                y = self.tonelli_shanks(rhs, self.p)
                if (pow(y, 2, self.p) - rhs) % self.p == 0:
                    return (x, y)
    
    def tonelli_shanks(self, n, p):
      
        if p == 2:
            return n
        if p % 4 == 3:
            return pow(n, (p + 1) // 4, p)
        
        Q = p - 1
        S = 0
        while Q % 2 == 0:
            Q //= 2
            S += 1
        
        z = 2
        while pow(z, (p - 1) // 2, p) != p - 1:
            z += 1
        c = pow(z, Q, p)
        
        x = pow(n, (Q + 1) // 2, p)
        t = pow(n, Q, p)
        m = S
        
        while t != 1:
            i, temp = 0, t
            while temp != 1 and i < m:
                temp = pow(temp, 2, p)
                i += 1
            
            if i == m:
                raise ValueError("No square root exists")
            
            b = pow(c, 1 << (m - i - 1), p)
            x = (x * b) % p
            t = (t * b * b) % p
            c = (b * b) % p
            m = i
        
        return min(x, p - x)  
    
    def point_addition(self, P, Q):
        if P == "O":
            return Q
        if Q == "O":
            return P
        
        x_p, y_p = P
        x_q, y_q = Q
        
        if x_p == x_q and (y_p != y_q or y_p == 0):
            return "O" 
        
        if P == Q:
            if y_p == 0:
                return "O"
            lam = (3 * pow(x_p, 2, self.p) + self.a) * pow(2 * y_p, -1, self.p)
        else:
            lam = (y_q - y_p) * pow(x_q - x_p, -1, self.p)
        
        lam %= self.p
        x_r = (pow(lam, 2, self.p) - x_p - x_q) % self.p
        y_r = (lam * (x_p - x_r) - y_p) % self.p
        
        return (x_r, y_r)
    
    def scalar_multiplication(self, k, P):
        result = "O" 
        current = P
        
        while k > 0:
            if k % 2 == 1:
                result = self.point_addition(result, current)
            current = self.point_addition(current, current)
            k = k // 2
        
        return result
    
    def generate_key_pair(self):
        private_key = random.getrandbits(self.k) % self.p
        public_key = self.scalar_multiplication(private_key, self.G)
        return private_key, public_key
    
    def compute_shared_secret(self, private_key, other_public_key):
        if other_public_key == "O":
            raise ValueError("Cannot compute secret with point at infinity")
        shared_point = self.scalar_multiplication(private_key, other_public_key)
        if shared_point == "O":
            raise ValueError("Shared secret is point at infinity")
        return shared_point[0]  

def main():
    key_sizes = [128]  
    trials = 1  
    
    print("Corrected ECDH Implementation")
    print("============================")
    
    for k in key_sizes:
        print(f"\nTesting {k}-bit ECDH")
        print("---------------------")
        
        try:
            params = ECDH(k)
            
            print("Alice generating keys...")
            alice_private, alice_public = params.generate_key_pair()
            print(f"Alice public key: {alice_public}")
            
            print("Bob generating keys...")
            bob_private, bob_public = params.generate_key_pair()
            print(f"Bob public key: {bob_public}")
            
            print("Computing shared secrets...")
            alice_secret = params.compute_shared_secret(alice_private, bob_public)
            bob_secret = params.compute_shared_secret(bob_private, alice_public)
            
            print(f"Alice's secret: {alice_secret}")
            print(f"Bob's secret: {bob_secret}")
            
            if alice_secret == bob_secret:
                print("Success! Shared secrets match.")
            else:
                print("Error: Shared secrets don't match")
                
            def is_on_curve(point, a, b, p):
                if point == "O":
                    return True
                x, y = point
                return (y**2 - x**3 - a*x - b) % p == 0
            
            print("\nVerifying curve points:")
            print(f"Alice public key on curve: {is_on_curve(alice_public, params.a, params.b, params.p)}")
            print(f"Bob public key on curve: {is_on_curve(bob_public, params.a, params.b, params.p)}")
            print(f"Base point on curve: {is_on_curve(params.G, params.a, params.b, params.p)}")
            
        except Exception as e:
            print(f"Error during {k}-bit test: {str(e)}")

if __name__ == "__main__":
    main()