# LinkedIn post draft: Project 1

How do you check a password against hundreds of millions of breached passwords without revealing it?

I built a tool to find out. It's Project 1 of 5 in my cybersecurity portfolio series.

The problem: typing your password into a website to "check if it's safe" is exactly what you shouldn't do.

The trick is called k-anonymity:
1. Your password is hashed on your own device (SHA-1)
2. Only the first 5 characters of that hash are sent
3. The server returns every breached hash that starts the same way, hundreds of them
4. Your device finds the match locally

The server never learns your password, or even which hash you were looking for.

What I built:
- A Python command-line tool with no dependencies
- A browser version that hashes everything client-side
- A strength checker that explains *why* a password is weak
- Tests that prove only 5 characters ever leave the machine

What I learned:
- Privacy can be built into how an API works, not just promised in a policy
- Hashing is not encryption, and the right hash depends on the job
- Designing code to be testable makes security claims provable

Code and step-by-step instructions to build it yourself: [GitHub link]

Next up: a file integrity monitor that catches tampering on your own machine.

What's a password habit you had to unlearn?

#cybersecurity #infosec #python #privacy #buildinpublic

<!-- Visual: screenshot of `python -m checker --explain` or the web page with the 5-character prefix highlighted -->
