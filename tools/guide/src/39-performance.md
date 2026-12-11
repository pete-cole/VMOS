title: Performance
group: System and help
lead: How hard the server is working right now: which processor cores are busy, how much memory is in use, and which program holds it.

![Performance](shot:19-performance)

## The processor

Open **Performance**. The **Processor** card shows one square for every logical core of the server. A square that is **yellow** is working, a **dark** one is waiting, and the number inside it is how busy that core is, in percent. A square glows more the harder its core works, the same way the lit window in the VMOS logo does.

Under the squares you see how many cores the server has, how busy they are together, and the *load average* (how many programs were waiting for a core over the last 1, 5 and 15 minutes; a number above the core count means the server is overloaded). When a machine is awake the card also says how many cores it may use.

## The memory

The **Memory** card has three numbers and a graph.

* **Total memory** is all the memory the server has.
* **In use** is memory that programs hold and the server cannot simply take back.
* **Available** is what is left for a new program, including memory that holds only saved copies of files, which is given back the moment it is needed.

The graph is black with yellow grid lines. The thick line with the glow is memory **in use**, the dashed line is **available**, and the bright line along the top is the **total**. Choose **1 minute**, **5 minutes** or **20 minutes** to change how far back it goes. Move the pointer over it to read the exact numbers for any moment. VMOS keeps taking readings while nobody has the page open, so the graph already has a past when you arrive.

## What is using the memory

The list under the graph shows who holds the memory that is in use, biggest first, with the share of the server's total each one has.

| Line | What it is |
|---|---|
| **The awake machine** (named, and marked *awake*) | The machine you are running. It also says how much memory the machine was given. Only one machine is awake at a time. |
| **VMOS** | VMOS itself, including the search index it keeps in memory. |
| **VMOS helpers** | Programs VMOS started for a job, such as installing updates into a switched-off machine or writing files into one. They appear only while the job runs. |
| **Other programs** | Everything else on the server (the desktop, a browser, and so on), one line per program, and the small ones added together. |
| **System and drivers** | Memory that belongs to the operating system of the server and no program in particular. |
| **Available** | What is free, and what the server will hand back when needed. |

!!! tip "The server keeps running out of memory"
    Look at the awake machine and at **VMOS**. If the two add up to nearly the total, give the server more memory (in Hyper-V Manager, or in the settings of whatever runs it), or give the machine less in its settings. When the server runs out of memory it ends the biggest program, which is usually the awake machine. VMOS notices, says so in its log and tells you why an update stopped.

!!! note "Who can see this page"
    Anyone signed in to the console, which means administrators. People who sign in at the portal see only their own machine.
