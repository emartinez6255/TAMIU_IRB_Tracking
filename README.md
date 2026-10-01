TAMIU IRB Tracking System — Team Setup Guide This guide takes a new team member from a clean computer to being able to run the current TAMIU IRB Tracking System locally with Visual Studio and connect to the shared MongoDB Atlas database.

What each team member needs Before beginning, each team member needs:
A Windows computer
A GitHub account
Access to the team's GitHub repository
Visual Studio with ASP.NET/.NET support
A MongoDB Atlas account if they need to view the database through the Atlas website
A MongoDB database username/password created by the project owner
Their public IP address added to the project's MongoDB Atlas IP Access List The current project uses: ASP.NET Core C# .NET 10 Visual Studio MongoDB Atlas MongoDB.Driver GitHub
PART A — INSTALL VISUAL STUDIO 2. Download Visual Studio Go to Microsoft's Visual Studio download page and download: Visual Studio Community 2026 Microsoft currently provides Community as a free edition for students and individual developers. Visual Studio Download Visual Studio Community Run the Visual Studio Installer. 3. Select the correct Visual Studio workload When the Visual Studio Installer displays the Workloads screen, select: ASP.NET and web development

This workload installs the tools needed for ASP.NET Core, C#, Razor, HTML/JavaScript, and web applications. Microsoft Learn Make sure .NET 10 support is installed because our project targets: net10.0

Then click: Install

The installation can take several minutes. If Visual Studio is already installed, open: Visual Studio Installer → Modify → Workloads → ASP.NET and web development

Microsoft also allows workloads to be added later through Tools → Get Tools and Features. Microsoft Learn PART B — GET THE PROJECT FROM GITHUB 4. Do NOT create a new Visual Studio project Do not choose: Create a new project

The project already exists. You are going to clone Eduardo's existing project from GitHub. 5. Clone the GitHub repository Open Visual Studio. On the startup screen choose: Clone a repository

Alternatively: Git → Clone Repository

Sign into your GitHub account if Visual Studio asks. Select the team's TAMIU IRB repository, or paste the repository URL supplied by the team. Choose a location on your computer, for example: Documents └── GitHub └── TAMIU_IRB_Tracking

Then click: Clone

Visual Studio supports cloning GitHub repositories directly through this process. Microsoft Learn 6. Open the solution After cloning, Visual Studio should detect the solution. Open the .sln file for the project. It should look similar to: TAMIU_IRB_Tracking.sln

The project should then appear in Solution Explorer with folders similar to: TAMIU_IRB_Tracking │ ├── Controllers ├── Data ├── Models ├── Views ├── wwwroot ├── Properties │ ├── Program.cs ├── appsettings.json └── TAMIU_IRB_Tracking.csproj

Your teammate does not need your: .vs bin obj

folders. Visual Studio creates those automatically. PART C — RESTORE PROJECT PACKAGES 7. Let Visual Studio restore the NuGet packages Because the .csproj file is stored in GitHub, Visual Studio knows which packages the project needs. This includes packages such as: MongoDB.Driver Microsoft.Extensions.Identity.Core Entity Framework packages still present during migration

Usually Visual Studio restores them automatically. If it does not, use: Solution Explorer → right-click Solution → Restore NuGet Packages

You can also open a terminal in the project folder and run: dotnet restore

Then build the project: Ctrl + Shift + B

You want: Build succeeded. 0 Errors

PART D — MONGODB ATLAS ACCOUNT There are three different types of accounts/users involved in this project, and the team should understand the difference.

MongoDB Atlas Account Used to log into the MongoDB website.

MongoDB Database User Used by the C# application to connect to Cluster0.

IRB Application User A PI, Co-PI, Reviewer, or ORSP Admin stored inside the TAMIU_IRB "users" collection.

They are not the same thing. PART E — CREATE A MONGODB ATLAS ACCOUNT 8. Create the Atlas account Each teammate who needs access to MongoDB's website should create a MongoDB Atlas account. MongoDB allows registration using:

Email
Google
GitHub MongoDB MongoDB Atlas account instructions Complete the account verification process. Important Do not create another MongoDB cluster. Do not create another TAMIU_IRB database. The team already has: Project └── Cluster0 └── TAMIU_IRB └── users
Everyone should connect to this same shared environment. PART F — PROJECT OWNER ADDS TEAM MEMBERS TO ATLAS This part should be performed by Eduardo/project owner. 9. Invite team members to the existing Atlas project In MongoDB Atlas go to: Security → Project Identity & Access → Users → Invite to Project

Enter the teammate's MongoDB Atlas email address. MongoDB separates an Atlas account from a database user. An Atlas account controls access to the Atlas website, while database users authenticate connections to the actual database. MongoDB For teammates who need to inspect or modify development data using Data Explorer, a role such as: Project Data Access Admin

can provide Data Explorer access without making everyone a Project Owner. MongoDB documents that Project Owners have significantly broader privileges, including managing project access, IP access lists, and database access. MongoDB You should avoid making every team member a Project Owner unless they actually need administrative control. PART G — CREATE A DATABASE USER FOR EACH TEAMMATE This should also be done by the MongoDB project owner. 10. Do not give everyone the same database password Instead of sharing: irbAppUser

with the entire group, create a separate MongoDB database user for each developer. For example: eduardo_irb_dev ricardo_irb_dev edwin_irb_dev gerardo_irb_dev victor_irb_dev

This makes it easier to remove access later without changing everyone else's credentials. 11. Create the teammate database user In Atlas go to: Security → Database & Network Access → Database Users → Add New Database User

Choose: Authentication Method: Password

Create a username, for example: ricardo_irb_dev

Create a strong password. Do not put this password in GitHub. For permissions, give the user: Role: readWrite Database: TAMIU_IRB Collection: leave blank

Leaving Collection blank allows access to all collections inside TAMIU_IRB. The developer needs read/write access because the application must perform things such as: Create users Create protocols Update protocols Create reviews Update status Create feedback

MongoDB requires a database user to authenticate connections to Atlas. MongoDB PART H — ADD EACH TEAM MEMBER'S IP ADDRESS 12. MongoDB will block computers that aren't allowed MongoDB Atlas requires the computer connecting to the cluster to come from an IP address listed in the project's IP Access List. MongoDB Each teammate needs their current public IP address added. Do not use an address such as: 192.168.1.10

That is a private/local network address. 13. Add the teammate's public IP The project owner goes to: Security → Database & Network Access → Network Access → Add IP Address

Add the teammate's current public IP. The resulting entry may look like: 123.45.67.89/32

MongoDB's setup interface also provides Add My Current IP Address when the person managing the project is connecting from that computer. MongoDB Important Public IP addresses can change. If a teammate was able to connect yesterday but suddenly gets a MongoDB timeout later, check: Atlas → Network Access

first. We already experienced this during development when the current IP changed. PART I — GET THE MONGODB CONNECTION STRING 14. Open the existing Cluster0 In MongoDB Atlas: Database → Cluster0 → Connect

Choose: Drivers

Choose: Driver: C# / .NET

Atlas will display something similar to: mongodb+srv://:@/?appName=Cluster0

MongoDB's official C# driver uses this connection string with MongoClient. MongoDB Do not post the completed connection string in Discord, GitHub, a report, or a public chat. 15. Replace the username and password For example:

becomes: ricardo_irb_dev

and:

becomes that teammate's database password. If a password contains characters reserved in URLs, MongoDB requires those characters to be URL encoded. MongoDB PART J — ADD THE CONNECTION STRING TO VISUAL STUDIO 16. Never put the MongoDB password directly into the code We are using ASP.NET User Secrets. Microsoft specifically provides User Secrets for development so sensitive configuration doesn't need to be committed to the source repository. The secrets are stored under the developer's local user profile rather than being part of the Git repository. Microsoft Learn In Visual Studio: Solution Explorer → right-click TAMIU_IRB_Tracking → Manage User Secrets

Visual Studio will open: secrets.json

Add the MongoDB configuration Put this into the teammate's local User Secrets file: { "MongoDB": { "ConnectionString": "THEIR_MONGODB_CONNECTION_STRING", "DatabaseName": "TAMIU_IRB" } }
For example, conceptually: { "MongoDB": { "ConnectionString": "mongodb+srv://ricardo_irb_dev:PASSWORD@CLUSTER_ADDRESS/?appName=Cluster0", "DatabaseName": "TAMIU_IRB" } }

Do not use that example literally. Use the connection string Atlas provides. Each developer should have their own local credentials. PART K — IMPORTANT GITHUB SECURITY RULE 18. Never commit credentials The GitHub repository should contain the program code, but not passwords or secret connection strings. The repository should ignore items such as: .vs/ bin/ obj/

*.user *.suo

.env .env.* secrets.json

*.log

Keep: Program.cs Controllers/ Models/ Data/ Views/ wwwroot/ appsettings.json TAMIU_IRB_Tracking.csproj TAMIU_IRB_Tracking.sln .gitignore

The .csproj is important because it tells Visual Studio which NuGet packages to restore. PART L — BUILD AND RUN THE PROJECT 19. Set the project as the startup project In Visual Studio: Solution Explorer → right-click TAMIU_IRB_Tracking → Set as Startup Project

Then build: Ctrl + Shift + B

You should see: Build succeeded. 0 Errors

Start the application Press: Ctrl + F5
A console window should appear. Look for: Now listening on: https://localhost:#### Application started.

For example: Now listening on: https://localhost:7243

Important The port might be different on another teammate's computer. So don't tell everyone they must use: 7243

They should use the port Visual Studio reports on their computer. Then open: https://localhost:THEIR_PORT/

PART M — VERIFY THAT MONGODB IS WORKING 21. First check the website The normal TAMIU IRB homepage should load. If the browser says: localhost refused to connect

check the Visual Studio console. The console should contain: Now listening on:

If it doesn't, the application isn't running. 22. Test database-backed functionality At the current stage of the project, the Login system uses MongoDB. A teammate can test: /Account/Login

They will need an IRB application test account stored inside: TAMIU_IRB └── users

This account is different from their MongoDB database username. For example: MongoDB Database Account ricardo_irb_dev

is used by the program itself to connect to MongoDB. Whereas something like: PI Account testpi@tamiu.edu

is used to log into the IRB website. Do not confuse the two. For development, the project owner can provide the team with appropriate PI, Reviewer, and Admin test accounts. PART N — WHAT TEAM MEMBERS DO NOT NEED TO INSTALL At the current stage, teammates do not need to recreate the old SQL Server database. The project is transitioning to: ASP.NET Core ↓ MongoDB.Driver ↓ MongoDB Atlas ↓ TAMIU_IRB

So they should not create their own SQL database or a separate MongoDB database just to run the current system. They also do not need to manually recreate your: Controllers Models Views MongoDbService MongoUserService AccountController authentication code

Those should all come from GitHub. PART O — RECOMMENDED TEAM GITHUB WORKFLOW Once a teammate successfully runs the program, they should not all directly edit main. Use separate branches, for example: main

├── eduardo-auth ├── ricardo-protocols ├── edwin-reviewer ├── gerardo-admin └── victor-documents

A teammate should: Pull latest main ↓ Create/switch to their branch ↓ Work on their feature ↓ Commit ↓ Push branch ↓ Create Pull Request ↓ Review ↓ Merge into main

That will prevent one person's Visual Studio work from overwriting somebody else's. Quick checklist before a teammate starts coding A teammate is completely set up when all of these are true: [✓] Visual Studio installed [✓] ASP.NET and web development workload installed [✓] .NET 10 available [✓] GitHub account has repository access [✓] Repository cloned [✓] .sln opens correctly [✓] NuGet packages restored [✓] MongoDB Atlas account created if Atlas UI access is needed [✓] Added to the existing Atlas project if needed [✓] Separate MongoDB database user created [✓] User has readWrite access to TAMIU_IRB [✓] Current public IP added to Atlas [✓] MongoDB connection string copied [✓] Connection string stored in Manage User Secrets [✓] Project builds with 0 errors [✓] Project is set as Startup Project [✓] Ctrl+F5 starts the server [✓] Browser opens localhost successfully [✓] Login/database functionality works

The most important rule for the group is: Clone the same code, connect to the same Atlas cluster, but use separate developer credentials. Do not recreate the application or create separate MongoDB clusters.

I would put this guide into your GitHub repository as a SETUP.md or README section, so every team member has the same instructions whenever they clone the project.
